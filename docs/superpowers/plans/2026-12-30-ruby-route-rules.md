# Ruby rules over the route list (plan 3, piece 3c)

Spec: `docs/superpowers/specs/2026-11-17-ruby-design.md` (Rule catalog). Certain means proven; nearly everything here is a hint and therefore REVIEW.
One finding per cause, never one per route: the affected routes are listed in its text (first 10, then a count).

| Rule | Reported | Not reported |
|---|---|---|
| AUTH-003 | REVIEW: a login, token or second-factor POST route without any limit that covers it | a limit in one of the short forms the Ruby README lists (`rate_limit`, a Rack::Attack `throttle`, throttling middleware, a captcha that stops the request, Devise `lockable`); anything else that looks like a limit is said in the REVIEW |
| RES-003 | REVIEW, once per project: API routes and no limiting anywhere | Rack::Attack in use (gem and at least one throttle), a throttling middleware, `rate_limit`, or no API routes |
| DES-001 | REVIEW, once per flow kind: sign-up, password reset, invitation, checkout / payment, voucher, code verification, by controller or path word on a POST / PUT / PATCH route, without a limit or captcha | words in unrelated names (`order` as sorting, `code` as source code, `coupon` in a GET list) |
| INV-001 | REVIEW only, never certain: a development tool gem (`web-console`, `better_errors`, `binding_of_caller`, `letter_opener_web`) that may be reachable outside development, stating the gem's groups, the mount or middleware line, its condition, a login in front and what the tool does by itself; GraphiQL / Swagger UI mounted without a login; set up only in `staging.rb`: says staging | the code surely limits it to development / test, or a login stands in front of the mount |
| INV-002 | REVIEW: the same path tail in two API versions, the older `unprotected` or `anonymous` and the newer `protected` | states equal, older one stricter, or the newer one unknown |

An unreadable limit (a dynamic path, a throttle from another file) gives REVIEW with that reason, not silence and not a claim that there is none.
