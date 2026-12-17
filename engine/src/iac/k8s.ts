/**
 * Kubernetes manifests (plain YAML, multi-document) and Helm `values.yaml`. Helm `templates/` are not rendered: they are
 * listed as not understood. The NetworkPolicy finding is concluded across ALL manifests read, only when nothing was
 * skipped (index.ts decides), per namespace.
 */
import { Ctx, secretInPairs } from "./ctx.ts";
import { MAX_DEPTH, get, getCI, isFalse, isTrue, items, num, str, type Value } from "./model.ts";

export function looksLikeK8s(v: Value): boolean {
  return v.k === "obj" && !!str(v.entries.get("apiVersion")) && !!str(v.entries.get("kind"));
}

const WORKLOAD_SPEC: Record<string, string[]> = {
  Pod: ["spec"],
  Deployment: ["spec", "template", "spec"], StatefulSet: ["spec", "template", "spec"], DaemonSet: ["spec", "template", "spec"],
  ReplicaSet: ["spec", "template", "spec"], ReplicationController: ["spec", "template", "spec"], Job: ["spec", "template", "spec"],
  CronJob: ["spec", "jobTemplate", "spec", "template", "spec"],
};
const POLICY_KINDS = new Set(["NetworkPolicy", "CiliumNetworkPolicy", "GlobalNetworkPolicy", "CiliumClusterwideNetworkPolicy"]);

/** what the NetworkPolicy conclusion needs, collected across files. */
export interface K8sNamespaces { workloads: Map<string, { file: string; line: number; resource: string }>; covered: Set<string>; clusterWide: boolean }
export const newNamespaces = (): K8sNamespaces => ({ workloads: new Map(), covered: new Set(), clusterWide: false });

export function checkK8sDoc(doc: Value, ctx: Ctx, ns: K8sNamespaces): void {
  const kind = str(get(doc, "kind")) ?? "";
  const meta = get(doc, "metadata");
  const name = `${kind}/${str(get(meta, "name")) ?? "?"}`;
  const namespace = str(get(meta, "namespace")) ?? "default";
  if (POLICY_KINDS.has(kind)) {
    if (kind === "GlobalNetworkPolicy" || kind === "CiliumClusterwideNetworkPolicy") ns.clusterWide = true;
    else ns.covered.add(namespace);
    return;
  }
  if (kind === "List") { for (const i of items(get(doc, "items"))) { ctx.budget.spend(); if (looksLikeK8s(i)) checkK8sDoc(i, ctx, ns); } return; }
  if (kind === "Ingress") {
    const tls = get(doc, "spec", "tls");
    if (!tls || (tls.k === "list" && tls.items.length === 0)) ctx.hit("XW-K8S-INGRESS-NO-TLS", doc.line, name);
    return;
  }
  const path = WORKLOAD_SPEC[kind];
  if (!path) return;
  const spec = get(doc, ...path);
  if (!spec) return;
  if (!ns.workloads.has(namespace)) ns.workloads.set(namespace, { file: ctx.file, line: doc.line, resource: name });
  podSpec(spec, ctx, name, doc.line);
}

function podSpec(spec: Value, ctx: Ctx, name: string, line: number): void {
  for (const v of items(get(spec, "volumes"))) if (get(v, "hostPath")) ctx.hit("XW-K8S-HOSTPATH", get(v, "hostPath")!.line || line, name, `volume ${str(get(v, "name")) ?? ""}`.trim());
  const podSc = get(spec, "securityContext");
  const containers = [...items(get(spec, "containers")), ...items(get(spec, "initContainers")), ...items(get(spec, "ephemeralContainers"))];
  for (const c of containers) {
    ctx.budget.spend();
    if (c.k !== "obj") continue;
    const cname = str(get(c, "name")) ?? "?";
    const sc = get(c, "securityContext");
    if (isTrue(get(sc, "privileged"))) ctx.hit("XW-K8S-PRIVILEGED", get(sc, "privileged")!.line || line, name, `container ${cname}`);
    const user = num(get(sc, "runAsUser")) ?? num(get(podSc, "runAsUser"));
    const nonRoot = get(sc, "runAsNonRoot") ?? get(podSc, "runAsNonRoot");
    // L3: runAsNonRoot false only means "not enforced"; an explicit non-zero runAsUser is still not root
    if (user === 0 || (isFalse(nonRoot) && !(user !== undefined && user > 0)) || (!isTrue(nonRoot) && !(user !== undefined && user > 0))) ctx.hit("XW-K8S-RUN-AS-ROOT", c.line || line, name, `container ${cname}`);
    const l = secretInPairs(get(c, "env"));
    if (l) ctx.hit("XW-IAC-PLAIN-SECRET", l, name, `in ${name.split("/")[0]}.containers.env`);
  }
}

/** Helm values.yaml: the common keys charts pass straight into the pod spec. Walked generically, depth capped. */
export function checkHelmValues(root: Value, ctx: Ctx): void {
  const walk = (v: Value, path: string, depth: number) => {
    ctx.budget.spend();
    if (depth > MAX_DEPTH || v.k !== "obj") { if (v.k === "list") for (const i of v.items) walk(i, path, depth + 1); return; }
    for (const [k, x] of v.entries) {
      const at = path ? `${path}.${k}` : k;
      if (/securityContext$/i.test(k) && x.k === "obj") {
        if (isTrue(get(x, "privileged"))) ctx.hit("XW-K8S-PRIVILEGED", get(x, "privileged")!.line, "values", at);
        const u = num(get(x, "runAsUser"));
        if (u === 0 || (isFalse(get(x, "runAsNonRoot")) && !(u !== undefined && u > 0))) ctx.hit("XW-K8S-RUN-AS-ROOT", x.line, "values", at);
      }
      if (k === "hostPath" && x.k !== "null" && !(x.k === "obj" && x.entries.size === 0) && !(x.k === "str" && x.v.trim() === "") && !isFalse(x)) ctx.hit("XW-K8S-HOSTPATH", x.line, "values", at);
      if ((k === "env" || k === "extraEnv" || k === "extraEnvVars") && x.k === "list") {
        const l = secretInPairs(x);
        if (l) ctx.hit("XW-IAC-PLAIN-SECRET", l, "values", `in values.${at}`);
      }
      if (k === "ingress" && x.k === "obj" && isTrue(get(x, "enabled"))) {
        const tls = get(x, "tls");
        if (!tls || (tls.k === "list" && tls.items.length === 0) || isFalse(tls)) ctx.hit("XW-K8S-INGRESS-NO-TLS", x.line, "values", at);
      }
      if (/^networkPolic(y|ies)$/.test(k) && x.k === "obj" && isFalse(getCI(x, "enabled"))) ctx.hit("XW-K8S-NO-NETWORKPOLICY", x.line, "values", at);
      walk(x, at, depth + 1);
    }
  };
  walk(root, "", 0);
}
