# Changelog

## Unreleased

- **Reads Java and Kotlin apps: Spring Boot / Spring MVC (with Spring Security) and Ktor.** `xwatch check` finds the
  routes of a Spring controller app (`@RestController` / `@Controller` with `@GetMapping`, `@PostMapping`,
  `@RequestMapping` and class-level prefixes, in Java or Kotlin) or a Ktor app (`routing { }`, `route()`,
  `authenticate { }`, `rateLimit { }`, `fun Route.x()` extensions), reads Spring Security's `authorizeHttpRequests` URL
  rules and `@PreAuthorize` / `@Secured` / `@RolesAllowed`, and checks the routes the same way as JavaScript, TypeScript
  and Python apps. Dependencies come from `pom.xml`, `build.gradle(.kts)` and Gradle version catalogs. Routes it cannot
  read (a constant path, a method-less `@RequestMapping`, HEAD, web sockets, type-safe Ktor resources, an extension
  nobody calls) are listed under coverage. The summary sent to the brain is unchanged (schema v1, framework `unknown`).

## 0.2.4 (17 Dec 2026)

- **Reads Python apps: FastAPI, Flask, Django, DRF.** `xwatch check` now finds the routes of a Python web app on its
  own, with no setup, and checks them the same way it checks JavaScript and TypeScript apps: sign-in, owner checks,
  money, AI and customer-data routes, rate limits. A repository with both (for example a JavaScript front end and a
  Python API) is read as one app.
- Routes the framework serves itself (such as the Django admin site) are listed under coverage as
  `framework_owned`, not checked as the app's own handlers.
- Python dependencies count toward the same dependency tags as npm packages (for example `stripe` or `openai`).
- The summary sent to the brain is unchanged (schema v1, no new field): a Python app goes out with framework
  `unknown` and the existing dependency tags. The wire version is `0.2.4`.

## 0.2.3 (16 Dec 2026)

- Finds a GET-by-id route with no sign-in that reads customer data, and SQL built by joining in request input
  (a local-only check; it reads code, so it never leaves the machine).
- One closing "When you need more" block at the end of a report (`XWATCH_NO_TIPS=1` hides it).
- Wire version `0.2.3`; the build refuses a version the brain list lacks. Also on JSR.
