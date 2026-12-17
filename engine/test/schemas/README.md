# Vendored JSON schemas (test-only)

Used by `engine/test/export.test.ts` to validate the export writers. Not shipped (`engine/test/` is outside the npm
`files` and the JSR `include`). Fetched 17 Dec 2026.

| File | Source | sha256 |
|---|---|---|
| `sarif-schema-2.1.0.json` | https://json.schemastore.org/sarif-2.1.0.json (the OASIS SARIF 2.1.0 schema in JSON Schema draft-07, `$id` raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json) | c96eb2d311c37b0a38cbd18c52d79a68f778bbd2d831abed7412d9850740f785 |
| `ocsf-1.10.0-detection_finding.json` | https://schema.ocsf.io/schema/1.10.0/classes/detection_finding?profiles= (OCSF 1.10.0, the current release on schema.ocsf.io that day; Detection Finding, class 2004, no profiles) | 3a8ebf7fd7af4d3273d083a8135b9f15b55b9818c9dd97126294fa3fa2254ecd |

ASFF (AWS Security Hub), Google SCC and Sentinel / Log Analytics publish no JSON schema; their tests check the fields
their API documentation lists as required.
