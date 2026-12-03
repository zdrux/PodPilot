# PodPilot Security Model

Last reviewed: 2026-09-05
Update when: identities, permissions, model data flow, storage, telemetry, or remediation scope changes.

## Enterprise development controls (2026-09-09)

Action chat uses requester self-approval only. No external approver or development
bypass can authorize writes. A command-scoped ephemeral capability links each
actual brokered write to its owner, live run, selected cluster and delegated browser
session. The broker holds the original HTTP body in memory while a modal displays
a redacted preview; approval binds to the method, path, query, content type and
body hash. The browser submits only the approval ID and decision, never replacement
execution text. Only the requester in the originating session with Action access may
decide, with CSRF protection and an atomic single-use claim. Kubernetes receives
the unchanged request using the same delegated token, subject to RBAC and admission.

Requests expire after 120 seconds or on command/session/run cancellation. A rejection
or expiry blocks subsequent writes in that turn. Restart cancels pending decisions
and marks interrupted executions indeterminate; no approval is replayed. Records
retain redacted previews, hashes, ownership, expiry and decision/outcome audit events,
never raw credentials or capabilities. Bodies larger than 64 KiB and binary bodies
are rejected before review; a turn is bounded to 64 proposals. This guard does not
promise rollback, dry-run validation or unchanged target state unless the request
itself includes Kubernetes preconditions. The agent must verify results afterward.

Incidents and alert investigations are diagnosis-only. Legacy mutation/approval
endpoints, runtime executor and controls are removed; migration retires outstanding
previews while retaining historical outcomes. Read/write admission and configuration
administration remain separate capabilities. The old Approver group setting is removed.

Delegated proxy requests record durable attempts before contacting the cluster
and accepted/rejected API responses afterward. Network interruption is recorded
as indeterminate. Request bodies, query strings and capability URLs are excluded.
Audit export requires read/write access, redacts sensitive detail keys, uses stable
event IDs and bounded snapshot pagination, and records the export itself. This
database is not yet an immutable external audit archive.

Auto-detect uses the initiating user's current delegated session with no runtime
identity fallback. Inventories expose collection limits and denied APIs. Candidate
URLs are not automatically trusted as credential destinations. CI/CD references
can extend an existing matching GitHub connector only for configuration admins;
they never create or expand credentials, choose between ambiguous connectors, or
follow cluster-supplied URLs. Unknown APIs remain visible inventory metadata.

## Trust Boundaries

The optional [incident response PoC](incident-response.md) adds a separate,
resourceName-restricted credential Secret for unattended read-only investigations
and Argo CD/GitHub connectors. Its authenticated webhook route bypasses interactive
OAuth only for the exact incident ingress path. Shared incident evidence is visible
to SRE Investigator-or-higher roles, never Viewer/Delegated Operator roles. Ask
continues to require user-delegated access, including incident handoffs.

Incident connector configuration does not confer trust transitively. Direct Argo CD and
GitHub endpoints own separate credentials and allowlists. An Argo CD connector configured
for Kubernetes API access deliberately reuses the selected registered hosting cluster's
read-only credential and TLS policy; it stores no second token, and this transport choice
does not authorize access to Argo-managed destination clusters. Server code matches
only exact Argo destination API origins/names and exact GitHub origin/repository identities.
The public `api.github.com` REST origin is normalized only to the corresponding
`github.com` repository host. For Kubernetes-backed Argo CD, an in-cluster
`https://kubernetes.default.svc` destination resolves to that connector's selected
hosting-cluster object rather than PodPilot's own runtime cluster.
Repository URLs, monorepo paths, revisions, managed-resource coordinates, Application
content, and all other connector responses remain untrusted evidence. An observed match
authorizes only the connector's bounded read and never expands the reused cluster credential
beyond its original Kubernetes API endpoint.

Connector discovery runs after an enabled connector is saved and on an explicit
**Test & discover** request. It stores only a bounded, redacted latest snapshot and
server-authored status; credentials and raw authorization headers are excluded. GitHub
discovery validates only repositories already present in the operator-approved allowlist
and does not enumerate every repository visible to the token. Argo CD discovery is limited
to configured projects and the bounded Application projection. Exact matches are displayed
as observed topology and confer no new credential, permission, target-cluster assignment,
or repository scope.

Incident Pod logs remain bounded retained evidence. Namespaced collectors are created from
validated labels on admitted firing alerts and exact namespaces observed by server-owned
cluster health or degraded-ClusterOperator relationship collectors. An alert, cluster object,
or model response never becomes a free-form path or selector. Current and Kubernetes
previous-container reads are issued only for exact Pod/container names observed in a prior bounded
Pod snapshot. When deeper or missing crash history warrants it, a server-authored Loki query uses
those same immutable coordinates against the namespace-selected container-log tenant
(`openshift*`, `kube*`, and `default` use infrastructure; others use application); arbitrary LogQL, label
selectors, tenants, and time ranges are not model inputs. The default Loki incident window is
six hours around alert onset with 2,000 lines / 96 KiB retained. Each selected log is sent alone
to the structured log specialist; the coordinator receives its redacted cited report
instead of the raw excerpt. Connector specialists likewise receive one bounded
connector result. The 64,000-token incident context setting reserves output and
protocol space, structurally compacts coordinator evidence by evidence type when
needed, and rejects an over-limit request before transmission. Concurrent specialist
and incident workers do not share evidence lists, credentials, or model contexts.

- Cluster objects, events, logs, annotations, and alert text are untrusted data and may contain prompt injection.
- Model output is untrusted advice and never authorization.
- Chat Markdown is parsed with raw HTML disabled. Template output is marked safe
  only after parser escaping and link-scheme validation; model and operator text
  cannot inject script or trusted HTML through chat formatting.
- The API is the policy enforcement point for tool scope, budgets, redaction, and future user authorization.
- OpenShift RBAC is the hard ceiling on cluster capability.
- Monitoring access remains read-only and split by platform API: the Thanos API
  uses `cluster-monitoring-view`, while Alertmanager uses the namespaced
  `openshift-monitoring/podpilot-alertmanager-api-view` Role.
- OpenShift Logging remains read-only through `cluster-logging-application-view`,
  `cluster-logging-infrastructure-view`, and `cluster-logging-audit-view`. The application
  tenant supplies aggregate namespace-volume evidence. Both container-log tenants supply
  exact-container history using server-owned routing. Ask can check the alternate tenant
  after a successful empty result, or both when `log_routing=check_both` is requested.
  Queries retain the same authorized endpoint, delegated credential provider and TLS
  policy; tenant denials remain visible and never cause identity escalation. The
  model can choose only `all` or the registered `node_scaling` activity filter, never
  author LogQL or choose arbitrary tenant names. Ask history is bounded by 24 hours,
  24 queries, 1,000 retained lines and 60 KiB of redacted text; coverage and filtering
  limitations accompany specialist and final-answer evidence. The audit tenant supports bounded
user-activity queries through a server-owned LogQL template; the model may extract only the
optional username, period, result limit, operation scope, and outcome filter. Omitting the
username requests matching activity across all users; a supplied username is matched exactly and
case-insensitively after regex escaping. PodPilot persists only projected audit fields—not raw
lines, request objects, or response objects. Infrastructure and audit access add investigation
visibility but no mutation authority. Raw bounded incident log excerpts are retained with the
incident evidence and remain visible only to SRE Investigator-or-higher roles.

The audit LogQL pipeline parses and filters those typed fields in Loki, then applies a server-owned
`line_format` projection containing only the bounded audit ID, timestamp, username, verb, object
reference, and response code. Raw request and response objects are therefore excluded before the
Loki response crosses the network; `query_range` uses newest-first direction and the requested
result limit over the filtered compact lines.

An omitted audit period is not interpreted as a one-hour evidence boundary. The broker expands a
bounded initial window until the requested result count is satisfied or the configured maximum
range is reached. Follow-up inheritance uses only the prior server-validated audit projection and
accepts a strict duration-only override; it does not derive a new username from chat prose.

## Credentials That Must Never Be Committed

- Red Hat/OpenShift pull secrets
- kubeconfig files and kubeadmin passwords
- service-account bearer tokens
- SSH private keys
- installer ISOs or generated installer working directories
- TLS private keys and raw Kubernetes Secret exports
- model provider API keys
- remote-cluster bearer tokens

Use projected service-account tokens in-cluster and short-lived credentials for
local development. Rotate any credential exposed in source control or chat.

## Initial Authorization Policy

### User-delegated Ask sessions

All deployed Ask sessions use the selected user's OpenShift identity on every selected cluster.
PodPilot has two execution entitlements: Investigator is permanently read-only; Read-Write may
choose **Investigate · read-only** or **Action · my cluster permissions** when creating a
conversation. Cluster selection and mode are immutable for that conversation. When
`PODPILOT_ROLE_INVESTIGATOR_GROUPS` is empty, every identity authenticated by the OpenShift OAuth
proxy receives Investigator access; a nonempty list restricts access to its members. Read-Write
and Breakglass remain explicit group-derived roles and an empty Read-Write list grants nobody
write access. Configuration administration is a separate group-derived capability.
Read-Write and Breakglass membership never implies configuration administration.

Users submit one username/password pair for clusters in one declared environment at a time.
PodPilot performs the challenging-client OAuth exchange against each exact registered origin,
validates `/users/~`, and immediately discards the password. Tokens remain only in API-process
memory for at most 24 hours, keyed by an HttpOnly session cookie, owner, and cluster. They are never
stored in SQLite, Kubernetes Secrets, browser storage, model input, runner JSON, commands, or logs.
Logout, replacement, local expiry, disable, and graceful shutdown attempt revocation. A remote
`401` removes the affected connection; the conversation remains durable and resumes after its owner
reconnects the affected clusters. On the next turn, the conversation binds to that owner's current
memory-only delegated session; ownership and the immutable cluster set are still enforced.
Additional cluster logins append to that browser session without replacing its existing
connections. Removing one connection revokes that token and invalidates only that cluster's proxy
capabilities; conversations that require the removed cluster remain durable but cannot continue
until it is reconnected.
Sidebar connection indicators are derived only from the current owner and HttpOnly delegated
session cookie. They expose no token material. Opening an unconnected cluster carries only its
registered ID through the login redirect; credentials are still submitted solely to the existing
bounded OAuth exchange and are discarded immediately afterward.

The broker issues separate random capabilities for read-only and Action use. Read-only capabilities
allow GET/HEAD/OPTIONS and the non-mutating SelfSubject access-review APIs; all other Kubernetes
mutation methods are rejected before the request reaches the cluster. Secret reads are allowed by
default under the delegated user's RBAC; `PODPILOT_SECRET_ACCESS_ENABLED=false` rejects Secret
operations in both modes, including Action with requester self-approval. Both modes
use the same agent loop and expose the same investigation tools; the capability is the enforcement
difference. Action capabilities inject the same
user token without reducing its permissions, so Kubernetes RBAC, admission, quota, and policy are
authoritative. The runner has neither the user token nor a projected service-account token.

Secret access and chat presentation are independent runtime policies. With
`PODPILOT_SECRET_CHAT_REDACTION_ENABLED=true` (default), the runner can consume raw
Secret data for local analysis while provider tool output and final chat answers
redact structured JSON/YAML Secret `data`/`stringData`, private-key PEM blocks, and
credential patterns. Public certificate PEM and derived certificate facts remain
available. The runner includes `openssl` for certificate inspection. Setting the
chat flag to `false` permits raw values in model tool results and persisted final
chat answers; it does not grant cluster access or bypass mutation approval. This
is an explicit model-data and chat-storage exposure override. Audit records,
operation-ledger excerpts and application diagnostics retain redaction regardless
of the chat flag. Existing saved messages are not rewritten when flags change.
Redaction is defense in depth: arbitrary shell projections or transformations of
unlabelled secret bytes cannot be reliably recognized. The agent is instructed
to analyze sensitive values locally and return non-sensitive findings while
redaction is enabled. Legacy typed diagnostic collectors keep their existing
Secret denylist; delegated Secret work uses the brokered runner.

The cluster registry stores API metadata only. Active entries are shared and configuration-admin
managed. Entries carry an environment, HTTPS API origin, tags, optional public CA bundle, and a
per-entry TLS verification choice. Only a configuration administrator may disable certificate and
hostname verification; the UI and conversation mark that interception risk and saves/tests are
audited. There is no deployment-wide TLS policy override and no stored remote bearer token.
The Cluster Management route and cluster mutation APIs are configuration-admin only. Users cannot
register personal/private clusters. Legacy private entries are excluded from user-visible cluster
selection and may be deleted only by a configuration administrator, which revokes any in-memory
delegated connection and retains an audit record.

The runtime system cluster follows the same delegated-user path. PodPilot uses the internal API and
OAuth service origins plus projected public CA bundles, but never substitutes the Pod service
account for an interactive Ask request.

The following historical design is superseded and retained only as migration context.

### Delegated sessions

When `PODPILOT_DELEGATED_ACCESS_ENABLED=true`, an authenticated user who matches none of the
configured Investigator, Read/write, or Breakglass groups is assigned the explicit Delegated
Operator application role. This is not inferred inside a conversation. The user must select only
enabled entries from PodPilot's configured cluster registry, including the runtime system cluster,
enter one username/password pair, and accept the
delegated-session warning. PodPilot performs the OpenShift challenging-client OAuth exchange,
validates `/users/~`, and immediately discards the password.
The API sends Basic credentials only after a Basic challenge from the exact HTTPS origin advertised
by that cluster's verified OAuth discovery document and refuses later cross-origin redirects.
Because all selected DEV clusters receive the same credentials, Configuration administrators and users must trust every
selected remote-cluster registration and its CA; a malicious but trusted API registration can advertise a
credential-capturing OAuth endpoint.

The returned OAuth token is retained only in API-process memory, keyed by a random HttpOnly
PodPilot session cookie, the authenticated PodPilot username, and the registered cluster ID. It is
never persisted in SQLite, a Kubernetes Secret, browser storage, a model prompt, a shell command,
or runner JSON. The API gives `oc-runner` a random loopback capability URL; the API proxy resolves
that capability and injects the bearer token on each Kubernetes request. The runner container has
no projected Pod service-account token. Kubernetes/OpenShift RBAC, admission, quotas, and policy
therefore evaluate writes as the signed-in remote user.

Delegated conversations persist `read_only` or `action` plus the originating session ID and an
immutable cluster list. They cannot be continued after that exact in-memory session expires, is
lost, or signs out; the user must reconnect and start a new conversation. Investigator, Read/write,
and Breakglass sessions use the same role-authorized workflow. The API service account retains its read roles for typed collection and
group resolution, but its projected credential is mounted only into the API and OAuth-proxy
containers—not the command runner.

The OAuth proxy receives its OAuth client secret through a projected, expiring service-account
token rather than a static token Secret. The pinned proxy does not reload that file itself, so its
container snapshots the startup credential into a private memory-backed volume and watches the
projection for rotation. A changed token terminates and restarts only the proxy container, which
loads the new credential. Neither the snapshot nor either token value is logged, persisted, mounted
into the runner, or included in a manifest.

PodPilot removes delegated tokens after 24 hours by default and attempts remote OAuth token
revocation on expiry, replacement, cluster hide/delete, logout, and graceful shutdown. The remote
cluster's standard OAuth token TTL remains authoritative (normally 24 hours). Because no token is
persisted, an API-process or node crash destroys PodPilot's only copy before it can revoke it; the
remote token can then remain valid until the cluster TTL or administrator revocation. This is an
explicit availability-versus-recoverability consequence of memory-only storage.

Each registered remote cluster may carry an configuration-admin-managed PEM CA bundle (maximum 64 KiB;
private keys rejected). PodPilot appends it to system trust for OAuth discovery/login, identity
validation, delegated API proxying, revocation, and tokenless connection tests. TLS verification
remains enabled; a custom CA is not an insecure-mode fallback.
For the runtime system cluster, PodPilot uses the in-cluster Kubernetes API and OpenShift OAuth
service endpoints with their projected API and service CA bundles; the user's token still crosses
the same memory-only broker and is evaluated by normal OpenShift RBAC.

### Unified delegated agent loop

Delegated Investigator and Action conversations use the same Chat Completions agent loop and the
same tokenless localhost `oc-runner` sidecar. Investigator commands receive only the random
read-only proxy capability; Action commands receive the action capability. The runner and model
never receive the user's token. The behavioral distinction is read-only versus role-authorized
Action; both use the same delegated agent workflow.
The API assigns each shell execution a random runner request ID before dispatch. An owner-requested
Ask cancellation may send only that identifier over Pod loopback to terminate the matching process
group; it cannot target another command by cluster name or expose the delegated token. Cancellation
does not reverse an API write that reached Kubernetes before process termination, so the UI and
persisted cancellation result state this limitation explicitly.

For operational diagnosis, the API logs a best-effort credential-redacted command preview capped
at 4 KiB together with its 12-character SHA-256 fingerprint. Operators must still treat
application logs as sensitive because arbitrary shell text cannot be proven secret-free. The
localhost runner client's HTTP response log contains only the runner-protocol status and body size.
The API's delegated Kubernetes proxy records the actual OpenShift API status; 4xx and 5xx bodies
are represented only by a redacted 2 KiB preview, truncation flag, and full-body digest while the
original response streams unchanged to `oc`. Successful response bodies and full error pages are
not logged.
Model-provider diagnostics follow the same bounded-error principle. Successful response content
remains excluded from ordinary Ask diagnostics, but every provider HTTP 4xx/5xx records a redacted
2,000-character error preview when a body is present. The normalized exception may expose that same
bounded redacted provider message to the operator; authorization headers, request messages, and
unbounded response bodies are never retained. A 4xx is categorized as a rejected request rather
than a provider outage.

The shared agent loop exposes registered HTTP-probe, audit, and metric collectors as model-callable
helpers alongside the arbitrary shell tool. Generic object LIST and SEARCH collectors are not
model-callable; the agent uses bounded brokered `oc get` commands and authors its own presentation.
Those typed reads retain their
normal fixed query construction, normalization, redaction, evidence persistence, read budget, and
bounded presentation. The API never invokes them merely because a classifier or enrichment pack
recognized a request. Their observations return to the model, which alone chooses the next tool or
the final answer. The final answer uses a structured stop contract (`complete`, `blocked`, or
`budget_exhausted`). The API rejects a claimed completion that declares remaining safe reads or
uses operator-deferral wording while action budget remains. It also blocks an exact same-cluster
shell-command repeat unless the model supplies one of the reviewed retry/comparison reasons. These
are loop-safety controls, not a deterministic runbook; the model still selects the evidence path.
Registered-source failures are authoritative only as failures: the model may not infer that an
add-on, API, or resource is absent from an unavailable adapter. If neither a registered reader nor
a successful shell verification produces evidence, normal code replaces the model prose with the
exact redacted collection failures.
Normalized failures retain a browser-safe category. In particular, Loki certificate verification
failures reach the model as `tls_verification_failed` rather than generic service unavailability;
certificate contents and endpoint secrets remain excluded.
Conversely, a successful registered observation is authoritative only for its declared scope.
Collector completion never disconnects, cancels, or terminates the model loop; the model may
interpret it, correlate it with another helper, verify it through shell, or answer.
Delegated Thanos and Loki clients resolve a fresh bearer token from the selected capability for each
request. The token is never placed in model or runner messages, and revoking or expiring the
memory-only capability immediately makes those adapters unavailable. Investigator and Action use
the same adapters; only the Kubernetes broker capability permits or rejects writes.

In legacy non-delegated mode, the runner uses the Pod's `podpilot-investigator` service account, not `ai-observer`, and the SNO
deployment helper fails before building if that identity can patch Deployments. Remote operators
must perform the equivalent authorization review before applying the optional agentic overlay. Cluster RBAC and
admission therefore remain the authoritative execution boundary. For a selected registered remote
cluster, the API reads only that cluster's token and brokers it over Pod loopback for one command.
The runner writes a mode-0600 per-command kubeconfig under `/tmp` and deletes it after execution;
the broker never places the token or kubeconfig in the model tool schema, command, result, or logs.
This is not container-level credential isolation: the command-runner sidecar shares the Pod service
account, whose RBAC can read the two resourceName-restricted credential Secrets, and can inspect its
projected token. Output redaction is defense in depth, not a guarantee against a model deliberately
transforming secret bytes. Command text, target cluster, and exit status are
audited. A bounded redacted stderr summary is retained only for failed commands; full shell output
is secret-pattern redacted before it is returned to the provider and is not persisted as evidence.
Provider reinjection applies a smaller 48 KiB shell-result ceiling and the configured model-input
ceiling independently of the runner's transport/output ceiling. Exceeding the input ceiling fails
locally before credentials or request content are transmitted to the provider.
Normalized deterministic enrichment is persisted as
evidence under the existing policy. Cluster output remains untrusted data and may contain
prompt injection. The runner binds only to Pod loopback, runs non-root with a read-only root
filesystem and dropped capabilities. Runner logs contain target identity, TLS mode, exit code,
duration, timeout state, and byte counts, never tokens, command text, stdout, or stderr. The runner
also reports whether either stream was truncated. It continuously drains both streams but retains
only the configured bounded prefix (256 KiB each by default), preventing verbose output from being
buffered without limit. Periodic idle and in-flight heartbeat log messages are suppressed; health
probes, command lifecycle events, and deadlines remain authoritative. Every shell process group is terminated at the
configured command deadline; the API has a slightly longer loopback HTTP deadline and the durable
Ask job retains its outer deadline.

Even with read-only RBAC, arbitrary shell execution can consume Pod resources, inspect files
readable by the runner container, and make allowed network requests. Do not enable this overlay on
a production cluster or compose it with `poc-cluster-admin`.

- The reusable base in `deploy/openshift/` remains a read-only observer policy.
- The disposable SNO development lab deliberately adds `cluster-admin` through
  `deploy/openshift/overlays/poc-cluster-admin/` so implementation and remediation
  experiments are not blocked by evolving RBAC.
- Outside the explicitly enabled SNO fixture above, the PoC exception does not relax
  product-level approval requirements: every
  proposed mutation must show its target, patch or command, risks, and rollback,
  then require a fresh explicit approval.
- Production packaging must not install the PoC overlay. It should use separate
  read and action identities with a small action allowlist.

The normal runtime and break-glass identities are separate. The
`ai-ops/podpilot-investigator` ServiceAccount runs the application and receives the custom
`podpilot-role-reader` ClusterRole, which permits only `get` on OpenShift Group objects for
application-role resolution. It is not bound to `cluster-reader`. Ask Kubernetes requests use
the signed-in user's memory-only delegated token through a read-only or Action broker capability.
`ai-ops/ai-observer` retains the disposable lab cluster-admin overlay only for development access.

Cluster audit queries use the same Ask authorization boundary: Investigator and Read-Write users
may request them; Viewer may not. Human application roles receive no direct Loki credentials from
PodPilot. Delegated adapters authenticate as the signed-in user; supporting platform-view bindings
on the runtime identity do not authorize Ask Kubernetes reads.

Model diagnostics follow the existing conversation and model-management authorization boundaries.
An Ask turn stores only normalized call metadata and token counts; it does not store provider request
bodies, response content, authorization headers, or credentials. The conversation owner sees this
metadata in a collapsed control. Model capability probes are configuration-admin-only, use fixed synthetic
inputs, and may store a redacted 4,000-character response preview so schema failures can be diagnosed.
Only the latest probe trace is retained on each profile and saving new profile settings clears it.

Pod-log autonomy does not give the model a free-form log client. Pod LIST evidence
creates bounded opaque candidate IDs for exact observed namespace/Pod/container
tuples. The broker resolves those IDs, rejects invented names before a Kubernetes
request, and caps deterministic fallback fan-out at three candidates within the
existing per-turn budget. Candidate rejection does not widen ServiceAccount RBAC;
a subsequent Kubernetes `pods/log` 403 remains an explicit RBAC limitation.

Standalone conversations are authorization-scoped to their immutable
`created_by` OpenShift username. Other users receive a not-found response and do
not see the conversation in history, including users with a higher PodPilot role.
Only the owner can continue or delete it. Deletion removes messages and retained
evidence but preserves an audit record containing the conversation ID and actor,
not message content. A per-user rate limit applies across all of that user's
conversations.

Standalone Ask conversations also pin an immutable cluster-ID selection and execution
mode. The browser cannot change either value on a continuation request. Normal code loads
only entries visible to the owner, refuses disabled or disconnected targets, obtains the
user token from the in-memory delegated-session vault, and attributes retained evidence
to the source cluster. Shared cluster metadata requires configuration-administrator capability;
users cannot create, update, test, hide, or delete cluster entries. Hiding any cluster, including
the system cluster, removes it from user selection and revokes live delegated connections without
removing metadata. Deleting a non-system entry removes its credential and registry metadata,
revokes live delegated connections, and retains historical conversation records with an unavailable
cluster reference. The system entry cannot be deleted. These operations require CSRF and
content-free audit metadata and never return a bearer token.

Remote Kubernetes API TLS verification defaults on in portable deployments. A configuration administrator may explicitly disable
certificate and hostname verification for one registered cluster. This is a
credential-bearing exception: a network attacker can impersonate the API server, steal
the bearer token, and alter evidence. The management page warns before use, the registry
stores the exception, connection tests audit it, and every affected Ask session displays one
compact connection-boundary indicator instead of repeating a limitation under each answer. The
chosen per-cluster setting is used for delegated login, typed Kubernetes reads, runner commands,
Route discovery, and the discovered Thanos and Loki endpoints used by registered telemetry tools.
There is no project-wide remote-cluster TLS override. This does not change model-provider or
ordinary application TLS policy.

Each Ask turn is an owner-scoped persisted job. Status and Server-Sent Event
endpoints return not found to every identity except the conversation creator,
regardless of that user's higher PodPilot role. Progress records contain bounded
server-authored phase labels and target summaries, never provider reasoning,
tokens, prompts, raw logs, or response bodies. A conversation with an active job
cannot accept another turn or be deleted. The browser reconnects with its existing
same-origin OAuth session; the API rechecks ownership before opening the stream.

## Model Data Policy

- Minimize collected fields before redaction.
- Remove tokens, authorization headers, credentials, private keys, cookies,
  connection strings, Secret values, and other configured patterns.
- Preserve provenance through stable object references and timestamps, not raw credentials.
- Do not retain raw evidence by default until retention and deletion rules are defined.
- Raw final-answer provider output is retained only when the conversation owner enables
  it for that question. Capture is limited to four redacted 16 KiB answer bodies, including
  provider/schema and PodPilot correction attempts; prompts and intermediate reasoning are
  never included. The output remains owner-scoped, is deleted with the conversation, is
  rendered as escaped text, and has no authority as evidence or an action.
- Evals must use synthetic or explicitly sanitized incident data.
- Model endpoint metadata, TLS mode, and optional public CA certificates are stored
  in SQLite. API tokens are not: each profile references an opaque key in the one
  resourceName-restricted credential Secret.
- Remote cluster origins, environment, ownership/visibility, tags, and TLS mode are
  stored in SQLite. User passwords are used only for the selected environment login
  exchange and discarded; resulting cluster tokens remain only in process memory for
  the OAuth-backed delegated session and are never returned to the browser.
- `insecure` TLS mode is an explicit PoC compatibility escape hatch. It disables
  server certificate and hostname verification, so a bearer token and model data
  can be intercepted. Prefer system trust or a custom CA and do not enable this
  mode for production endpoints.
- `plaintext` transport is a separate explicit exception for model workloads
  reached directly through Kubernetes Service DNS. It accepts only
  `service.namespace.svc` and `service.namespace.svc.cluster.local` HTTP hosts;
  external HTTP names, IP addresses, embedded credentials, and mismatched
  transport selections are rejected. Traffic and bearer tokens are still
  unencrypted inside the cluster, so production deployments should prefer HTTPS,
  NetworkPolicy, and a trusted service certificate.

## Curated Memory Policy

Cluster memory accepts only configuration-admin-curated Markdown or text and redacts common
secret patterns before persistence. Every immutable version records its source,
owner, cluster and optional namespace/resource scope, verification state,
sensitivity, review time, optional expiry, and checksum. Audit events retain IDs
and metadata but not document content.

Only current, enabled, reviewed, unexpired versions are retrievable. Normal code
applies global, explicit-cluster, required-tag, and namespace filters before ranking;
restricted entries require
the read/write role. Search text is converted to a bounded quoted FTS expression,
so operators and cluster-derived text cannot supply SQLite FTS instructions.
Retrieved memory remains untrusted guidance rather than live evidence. Delegated-agent context
receives eligible internal chunks annotated with their
applicable clusters; memory cannot define a tool, authorize a read, support a live-state citation,
or enter investigation-chat/remediation workflows in this release.

## OpenShift Authentication And Application Roles

By default (`PODPILOT_AUTH_MODE=delegated`), PodPilot serves its edge-terminated HTTPS Route
directly from FastAPI on port 8080 without an `oauth-proxy` sidecar, so operators who have accounts
on target clusters but not on PodPilot's hosting cluster can still use Ask PodPilot:

- Unauthenticated front-door visitors receive an opaque `HttpOnly`, `Secure`, `SameSite=Lax`
  `podpilot_delegated_session` cookie and the read-only `Delegated Operator` role.
- Ask conversations are stored in SQLite scoped to a non-reversible SHA-256 prefix of that session
  ID (never exposing the raw cookie), and delegated cluster tokens remain strictly in API-process
  memory (`DelegatedSessionVault`). Starting or continuing Ask requires at least one connected
  delegated cluster.
- Action mode, Incidents, and all configuration management routes (`/settings/*`, `/memory`,
  `/settings/connectors`) are hidden and return `403` for non-admin sessions.
- Administrators authenticate via **Admin sign in** (`/admin/login` → `POST /api/v1/admin/login`),
  which verifies local OpenShift credentials against the hosting cluster's OAuth service, discards
  the password, immediately revokes the temporary OAuth token, and verifies membership in
  `configuration_admin_groups` using `podpilot-role-reader`. Admin sessions live only in API-process
  memory (`AdminSessionStore`) and re-check group membership on each request.

Legacy `PODPILOT_AUTH_MODE=proxy` remains supported for deployments that place an OAuth-aware proxy
in front of the Route and forward `X-Forwarded-User`. A remote cluster uses its existing identity
provider; the disposable SNO lab uses its local `podpilot-htpasswd` provider.

| Configured role | PodPilot permission |
| --- | --- |
| Any authenticated OpenShift user | Viewer: view health, alerts, investigations, collected evidence, and audit history |
| Investigator groups | Start analyses and use investigation-scoped chat |
| Read/write groups | Start Action chats and self-approve their own brokered writes |
| Breakglass groups | Action and configuration access; writes still require requester approval and delegated RBAC |

The GUI RoleBinding admits the built-in `system:authenticated` group to the exact
PodPilot Service. The application defaults authenticated users to Viewer, accepts
multiple existing LDAP-synchronized OpenShift Groups for each elevated role, and
assigns the highest match. Human users
do not receive `cluster-reader` or mutation RBAC; the application records the
authenticated actor separately from its runtime ServiceAccount.

The **Manage** navigation and the cluster, model, and cluster-memory configuration
pages are hidden from other roles and independently reject their API requests.

The Route and Service expose only the OAuth proxy. FastAPI listens on Pod loopback,
so clients cannot directly forge `X-Forwarded-User`. The proxy does not forward
access tokens or bearer tokens upstream, uses secure same-site cookies, and
performs a SubjectAccessReview for `get` on the `ai-ops/podpilot` Service before
granting access. The API reads only configured elevated-role Group objects; no
Group lookup is required to assign Viewer.

The front-door proxy cookie has a fixed eight-hour lifetime and uses a stable Secret-backed signing
key so it remains readable across Pod restarts. Cookie refresh is disabled because the OpenShift
provider in the pinned proxy cannot renew the original OAuth access token; enabling refresh merely
revalidates that token and can turn a cluster's one-hour access-token policy into an unintended
one-hour PodPilot logout. This means front-door OAuth token revocation is not observed by the proxy
until the bounded cookie expires or the user explicitly logs out. Current OpenShift Group membership
is still resolved by FastAPI for application-role authorization.

OpenShift usernames may contain colons, including virtual users and service-account
identities. PodPilot accepts that identity syntax. A valid proxy-authenticated
identity without an elevated mapping receives Viewer; a missing or invalid proxy
identity remains an authentication failure (401).

Milestone 3 introduced one state-changing application operation: creating a local
investigation record. It requires Investigator-or-higher application role and a
same-site double-submit CSRF token. The server re-reads the active Alertmanager
fingerprint instead of accepting alert content from the browser. Alert labels,
annotations, events, status messages, image references, and bounded Pod logs are
secret-pattern redacted before investigation persistence and treated as untrusted
evidence; no model receives them. Secret resources and pull-secret contents are
never read by the workload collector.

Milestone 4 permits configuration-admin users to update one fixed model-credential
Secret through a dedicated settings endpoint. RBAC limits `get`, `patch`, and
`update` to `ai-ops/podpilot-model-credentials`; it cannot create or enumerate
Secrets. The browser may submit a replacement token over the protected Route, but
the server never returns it, stores it in SQLite, includes it in audit details, or
sends it to model prompts. Model profile save and probe operations require the
same-site CSRF token and create audit events. Provider errors are normalized to
type and HTTP status without response bodies that may echo sensitive material.
Operational logs record provider-probe and Ask workflow phase/outcome metadata.
For schema failures they may include only bounded Pydantic field locations and
error types; tokens, prompts/questions, response bodies, and evidence are never
logged.

Normalized alert and workload evidence is framed as untrusted JSON for every
model call. Responses must pass PodPilot's Pydantic schema and remain advisory;
they cannot register or execute actions. `store=false`, bounded timeouts, disabled
SDK retries, and output-token limits apply to both probes and investigations.
Capability readiness also requires the provider to return schema-valid discovery
`ReadPlan`, candidate-selection `CandidateReadPlan`, and `AdHocAnswer` objects, rather than relying on a simpler structured
output probe as a proxy for the live Ask workflow. A Chat Completions validation
failure receives at most one explicit correction attempt containing only bounded
field/type diagnostics and static cross-field `ReadIntent` rules, not the rejected response body.
If that correction remains invalid after an initial valid no-read stop, only an independently
compiled exact coordinate from the operator request may seed the existing recovery anchor; no
field from the malformed intent is executed or used as a target.
The API supplies a fixed descriptive default when only `ReadPlan.scope_summary`
is absent; this field never controls a cluster read. Before execution, well-known
Kubernetes and OpenShift Kind/apiVersion pairs may be canonicalized, while all resources,
including installed CRDs, are resolved against live API discovery and the verb advertised
there. The broker has no per-resource operational allowlist. It retains a small explicit
denylist for Secrets, token/identity/access-review resources, and all subresources; selected
coordinates also remain subject to ServiceAccount RBAC and strict read-only verb validation.
Only limitations produced by the trusted read broker are promoted as collection
limitations; model-authored planning caveats are not represented as observed
collection failures.

Evidence relationship graphs and capability ledgers are deterministic, bounded projections of
already-redacted observations and server-known broker state. They remain server-side; the planner
receives only compact evidence, opaque action labels, and a bounded policy-filtered readable API
catalog. Graph frontier hints, structured
investigation gaps, model-authored prose, and cluster content remain non-executable.
The capability classifier may additionally receive up to 24 opaque references for non-Secret exact
objects already present in that redacted relationship graph. A model-selected reference ID is bound
server-side to the retained kind, namespace, and name and still passes live discovery, deny, RBAC,
and read-only broker validation; model-authored replacement coordinates are not trusted.
For related collection queries, the model may select a separate parent scope ID and a syntactically
valid Kubernetes label key. Server code supplies the label value exclusively from the selected trusted
parent name, carries its namespace into the LIST, rejects parent names that cannot be label values, and
retains the existing result ceiling and broker checks. The model cannot author or replace that value.
Suggested-check buttons are
compiled only from unread server-owned candidates and are scoped to the source assistant message and
conversation owner. Their CSRF-protected endpoint reloads the persisted descriptor, verifies the
conversation cluster and read-only capability, rejects mutation language, and lets the unchanged
broker rederive and authorize the exact action. The browser cannot submit a target, namespace, tool
payload, Secret read, or mutation. A linked evidence-extension run excludes prior chat history and
summary from model context while retaining bounded, redacted supporting evidence.
For ordinary traversal, server code holds each
typed intent and exposes only an opaque candidate ID plus a redacted description. Unknown, modified,
or stale IDs are rejected; candidate prose is never parsed for coordinates. The model may return a
schema-valid candidate selection or author up to three object-only discovery, GET, LIST, or field-search
reads. Model-authored Pod-log, Secret, identity/token/access-review, subresource, probe, metric, watch,
command, and mutation requests are outside this compact schema. Every authored object read is
independently checked for normalization, duplicate suppression, budget, resource sensitivity,
read-only verb, live discovery, scope, and ServiceAccount RBAC before execution. Goal pinning
and no-progress repair do not widen that authority.
The final-answer schema contains only narrative and citations. It cannot authorize or describe a
clickable action. Normal code independently selects remaining unread server-owned candidates for
display, and strips provider recommendation-schema tails from narrative Markdown. Names, namespaces,
URLs, JSON fields, mutations, and other final-answer prose are never retained as an intent; only the
planner's schema-valid object-read fields can enter broker validation.
The sole URL-probe exception is an absolute HTTP/HTTPS URL copied exactly from the operator request;
normal code validates it and retains the typed intent server-side. Healthy Pod-log candidates are
exact namespace/Pod/container tuples derived from collected Pod evidence and are exposed only when a
structured log gap makes them relevant. Both still pass budget, deny, read-only, redaction, and audit policy.

Bounded Pod logs are untrusted evidence. Deterministic log-signal classification
matches fixed operational patterns only; it never executes, evaluates, or follows
instructions found in log text. Samples, paths, endpoints, and timestamps are
bounded and pass through the existing redaction boundary. Findings are supplied to the
planner as optional evidence-derived candidates; they do not automatically cause Pod, Event,
log, or configuration reads. Any continuation must be returned as a typed plan and independently
pass grounding, budget, sensitivity, verb, and RBAC checks. Pattern matches are signals and do
not establish causality without corroborating evidence.

Model-planned `watch` is time- and event-bounded and uses only Kubernetes watch semantics;
it does not create a long-lived background monitor. Discovery, get, list, search, logs,
metrics, probes, and watch consume weighted units within one 25-unit turn. Broader discovery
does not grant broader authorization: an HTTP 403 is retained as a scoped collection
limitation, not treated as permission to try a different API with similar names.

Final-answer context uses a compact copy of already-redacted evidence; compaction never
modifies the durable observation or expands model exposure. The correction path reuses
the same compact context and adds only a fixed validation code and bounded instruction;
it never includes the rejected model response or additional evidence. Deterministic fallback content is built solely
from persisted summaries and stable evidence IDs and cannot initiate new reads or actions.
An empty Chat Completions content field receives one schema-only correction. If the final provider
call still fails after successful reads, PodPilot returns a cited deterministic answer from those
persisted observations instead of discarding them; the provider status and failure remain visible.
Answer-time capability wording is checked against the server ledger. Calling an actionable,
unattempted check "unavailable" causes one bounded correction; collection failures and RBAC denials
remain visible and are never rewritten as successful evidence.

## PoC Storage Exception

The SNO overlay uses a static node-local PV at `/var/mnt/podpilot`. It is acceptable
only on this disposable single-node development cluster. It has no storage-level
encryption, capacity enforcement, HA, snapshot, or backup guarantee. Model tokens
remain in an OpenShift Secret and must never be written to SQLite. Production must
use a supported CSI-backed block volume, backups, retention controls, and tested
restore procedures.

## Remediation Boundary

The PoC may execute approved changes through its cluster-admin identity. The
orchestrator must still require explicit human approval, re-read resource versions
before applying, prefer server-side dry-run, record before/after state, enforce
timeouts, and present rollback. Production must use a separate action service and
identity with a small allowlist rather than cluster-admin.

The former milestone 5/6 registered remediation execution path is retired.
Historical action rows do not authorize any new execution. Incident collectors and
investigation endpoints have no remediation executor or approval routes.

Milestone 7 does not give the model Kubernetes credentials or a generic tool
channel. Normal code selects check types and exact namespace/Service scope from a
normalized alert. The browser submits only an investigation ID, and an
Investigator role plus same-site CSRF is required. The API atomically claims at
most `PODPILOT_DIAGNOSTIC_MAX_CHECKS` queued records and invokes a fixed read-only
executor. Service selectors influence only bounded API LIST filters; cluster
text is redacted and returned as evidence, never evaluated as instructions.
Check failures are durable and do not fall through to shell, retries, broader
scope, Secrets, active probes, or mutation.
The reusable observer role adds only read access to `discovery.k8s.io`
`EndpointSlices`; Service, Pod, and Event reads were already part of its evidence
ceiling. No new mutation or Secret permission is introduced.

Milestone 8 keeps chat on the same evidence and authorization side of the trust
boundary. Operator text and conversation history are untrusted, redacted, and
bounded before a provider call. Incident chat can invoke the same schema-validated
read-plan broker as standalone Ask, but the provider receives neither Kubernetes
credentials nor a generic execution channel. Normal code canonicalizes, bounds,
deny-checks, executes, redacts, persists, and audits every proposed read. Secrets,
access reviews, arbitrary subresources, commands, and mutations remain unavailable.
The typed HTTP probe is an explicit exception to the former active-probe boundary:
it sends only unauthenticated HEAD or bounded GET requests, follows no redirects,
validates TLS, and records the logical Host/SNI name separately from an optional
TCP connection override. Structured output distinguishes evidence-based,
general-guidance, and insufficient-evidence answers. The API—not the model—validates
citation IDs against persisted observations and withholds uncited factual claims.
A missing structured citation may be recovered only from an exact observation ID
present in both the provider answer text and the allowlisted evidence supplied for
that request. Partial or invented IDs remain uncited, and the internal marker is
removed before display.
A deterministic contradiction guard additionally prevents a TLS-stage certificate
failure or sidecar-only log evidence from being presented as proof that an
application backend serves plain HTTP. The evidence drawer renders only the same
persisted redacted observation payloads and normalized facts already inside this
boundary. Jinja autoescaping remains enabled, raw cluster HTML is never trusted,
and bounded log excerpts retain the collector's existing size and redaction limits.
When current-turn Pod logs exist, the API makes a separate structured provider request that
contains only the redacted operator question, bounded log coordinates/excerpts, and evidence
IDs; it supplies no conversation history or credentials. Log text remains untrusted input.
Normal code allowlists returned citations and rejects a model-quoted supporting excerpt unless
it occurs in the cited supplied log text after whitespace normalization. The analysis is shown
as a potential issue rather than authoritative evidence or root cause.
Trust-only TLS failures may trigger one identical probe with verification disabled;
the retry remains unauthenticated, carries no credentials, preserves Host/SNI, is
bounded by the normal read budget, and records the identity-verification limitation.
Proxy certificate-error findings may inform a model-selected exact Pod, owner, Event, or
configuration read when its target is grounded in server-observed coordinates or explicit
object references. Log text alone never supplies a callable target, Secret reads remain denied,
and the resulting finding is evidence rather than an instruction or root-cause claim.
A `run_queued_checks`
proposal cannot call the executor; it renders a separate button backed by the
existing Investigator, same-site CSRF, server-owned plan, atomic claim, and audit
controls. Chat audit events contain IDs, modes, citations, bounded read targets,
limitations, intent name, and counts, not message bodies or evidence payloads.

Dynamic API discovery does not expand this execution boundary. The provider sees
only a policy-filtered catalog of resource names, Kinds, scope, and apiVersions;
it does not receive discovery credentials or callable clients. Secret, OAuth
token, identity, user/group, access-review, and every subresource entry are
removed before planning. The broker independently resolves the selected plural
resource, confirms the requested `get`, `list`, or `watch` verb is advertised, rejects
ambiguous names unless group-qualified, and still relies on the investigator
ServiceAccount's RBAC for the final authorization decision. Recursive redaction
and compact payload ceilings apply to discovered built-ins and CRDs alike.
ConfigMap LIST evidence contains metadata only. After an exact broker-authorized ConfigMap GET, the
final-answer model may receive at most a small bounded projection of `data`; recursive sensitive-key and
value redaction runs before that projection. When the operator explicitly asks to show configuration,
PodPilot may automatically GET a bounded number of exact same-namespace ConfigMaps whose names were
observed in the structured spec of an exact source object. This relationship traversal cannot infer names,
does not apply to Secrets, and remains subject to broker policy, RBAC, read budgets, and redaction. Secret
objects remain denied regardless of references or RBAC.
An API `403` becomes an explicit operator-facing limitation naming the
`podpilot-investigator` ServiceAccount, requested read verb, resource, scope, and
the need for an administrator-granted permission. The answer validator prepends
that RBAC boundary only when the answer remains uncited and insufficient. Unrelated denied reads remain
visible as limitations without replacing a supported answer. When no evidence could be collected, the
validator preserves the blocking boundary rather than replacing it with a generic request for a narrower
question.
Model intent classification does not authorize access. Planner decisions and
supporting evidence IDs are schema-validated; unsupported operational answers
are repaired once. If both initial plans stop before collecting evidence, a
recovery may compile one read only from a single exact coordinate already present
in the operator request; it cannot choose a generic catalog target or continue a
server-authored traversal. The broker still validates scope and verb, applies
limits and redaction, and submits the request using the investigator ServiceAccount,
so Kubernetes RBAC remains the maximum read boundary.

Relationship traversal does not grant the model a general Kubernetes query interface. Normal code
derives bounded graph edges only from observed owner references, typed object-reference structures, and
registered selector contracts with known target Kinds. The provider sees opaque relationship IDs and
descriptive coordinates but never the retained read hints. A selected forward or reverse edge is rebound
to the server-retained exact name or complete selector, resolved through the safe live catalog, deduplicated,
and charged against the normal hop/read budget. Unknown free-form strings, inferred names, Secret targets,
cross-namespace owner guesses, and model-authored field paths or selectors cannot create executable edges.

Milestone 9 treats Prometheus label values as untrusted selectors, not query text.
The server owns both supported PromQL expressions and
JSON-escapes exact-match values. Thanos access uses the projected service-account
token, the OpenShift service CA, a fixed service URL, bounded timeout, 64 KiB body
limit, and series cap. Responses are shape-validated and redacted. The model and
browser cannot submit PromQL. The later ad-hoc HTTP probe deliberately allows any
absolute HTTP/HTTPS destination selected by the model, including values derived
from untrusted cluster evidence. This is an SSRF-shaped capability accepted for
the operator-oriented environment: the workload currently has no egress-deny
NetworkPolicy, so reachable internal and external endpoints are in scope. Risk is
bounded by a typed method set, no credentials or custom headers, no redirect following,
verified TLS by default, short timeouts, response-size ceilings, redaction, per-turn read budgets,
ownership, attribution, and audit records. It does not execute text, shell syntax,
or commands found in evidence. Deployments requiring a narrower boundary must add
egress or destination policy before enabling this capability outside the PoC.

Ad-hoc metric trends preserve the same boundary: the model selects only an enumerated
metric and typed scope/time parameters. Kubernetes coordinates are syntax-validated, and
server code owns every PromQL metric name, label, function, and aggregation. The browser and
model never receive the projected token or a generic PromQL field. Range responses must be
matrices and remain bounded by time, points, series, bytes, timeout, and redaction policy.
Deployment and node membership are derived from server-owned kube-state-metrics joins, not
model-provided selectors. Namespace, Deployment, and node consumer rankings expose only
already-authorized monitoring labels and must be described as container/Pod attribution.
Kafka, ingress, MachineConfigPool, HPA/workload, storage, ClusterOperator, API server, scheduler,
etcd, Prometheus/Alertmanager, and LokiStack
capability packs use the same registered-template boundary. The provider may select only enumerated
signals, typed groupings, and an exact target or opaque ID from server-supplied recent object
references. Normal code rebinds opaque IDs to retained coordinates and rejects invented target
names, namespaces, cross-Kind references, unsupported signal/scope combinations, and attempts to
route explicit telemetry questions through inventory. Exporter absence produces a limitation; it
never relaxes the boundary to model-authored PromQL.
Unknown CRDs stay on the generic discovery/object/relationship broker unless a reviewed metric
profile is registered. Neither CRD discovery nor a model guess can promote an arbitrary series name,
label matcher, unit, or aggregation into executable telemetry.
No node shell, `/proc` access,
host PID inspection, privileged DaemonSet, or process-level credential is introduced.
Namespace log-volume rankings preserve the typed metric boundary. The model selects only the
registered metric, period, and limit; server code owns LogQL and authenticates to the LokiStack
gateway. Responses on that aggregate path are capped and reduced to namespace/byte aggregates,
with no log lines returned or persisted. The separate incident-only exact-container path is bounded
and described above. Cluster-wide Loki authorization can technically permit raw queries, so production
deployments should isolate this credential behind PodPilot and restrict direct gateway access.
Operator-authored periods are parsed only into bounded integer seconds and never become LogQL text.
Projected Route destination names are treated only as observed Kubernetes object references
eligible for the existing exact read broker. They do not authorize mutation, arbitrary name
construction, credential access, or traffic to a new destination.
For private, self-signed, or component-managed certificates, a model may explicitly
select `tls_verify=false` on one HTTPS troubleshooting probe. SNI remains enabled, the
bypass is persisted and displayed as a limitation, and the observation establishes only
reachability/protocol behavior—not authenticated server identity. This exception never
applies to Kubernetes API, model-provider, credential-bearing, or default application TLS.

Bounded resource search does not grant a query language or raw API access. Normal code
allows only validated dot-separated object field paths, scans at most the configured ceiling, returns a small
match set, applies the existing sensitive-kind deny policy, and redacts the evidence.

Concurrent Ask execution remains bounded inside one application Pod. The default pool has three
workers and allows at most two running jobs per user, preventing one operator from occupying the
entire pool when another user's work is queued. Conversation ownership, status/SSE authorization,
per-user submission rate limits, ContextVar-scoped raw-response capture, read budgets, provider
timeouts, and ServiceAccount RBAC apply independently to every run. Raising concurrency increases
model cost and Kubernetes/provider request pressure and must not be treated as expanded authority.


Remote Ask telemetry applies the registered cluster TLS policy to both Kubernetes
Route discovery and subsequent Thanos/Loki requests (application, infrastructure,
and audit tenants). Explicit TLS-ignore takes precedence over a stored custom CA;
otherwise the custom CA augments system trust. System-cluster telemetry continues
to use its internal service CA. This policy is scoped to the selected cluster.
