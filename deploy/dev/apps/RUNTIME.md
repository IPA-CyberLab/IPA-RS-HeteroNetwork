# Selected DEV Runtime

`deploy/dev/site.json` now contains the independently observed DEV and production
cluster UIDs, the verified internal DEV API origin, DNS and API backend ranges,
approved owner email and immutable dependency image pins. Email configuration
does not establish the owner's verified OIDC subject or sudo authorization.
Public DNS, ingress, owner enrollment and application rollout remain separate.

`prepare-runtime.py` uses the existing environment renderer and selected release
checkouts without changing channels, repositories or Kubernetes. All four chart
checks must pass before publishing an exclusive output directory. It includes
per-application Kubernetes Lists and a provenance manifest containing full source
commits, primary/companion images, dependency images, site/channel content hashes,
actual cluster identities and each output hash. Namespace normalization rejects
foreign namespaces and unknown scopes. Exact repeated publication verifies bytes
without replacing them. This initial preparation is not an Argo sync.

## Prepared Revision 15

All selected chart checkouts matched the real release commits and were clean.
Actual-site Helm checks passed: Cloud12, Flow31, Flash12 and Syouyu21 resources.
Manifest SHA256:
`57adfb9d4f123e77c486fd46a2fc9f83b7cb537f56d119ea796ee0afe3f671a3`.
The four application Lists are staged on DEV1 under
`/opt/heteronetwork-dev-runtime-9c76ee6d`; staging did not apply all applications.

Newly inspected upstream multi-platform digests on 2026-09-11:

- Coturn4.16.0: `sha256:01fc8655e7c262fa4ccfb8dca74ff80fb372b0ee021e80370a4d3e3dd01a951e`
- Garagev2.3.0: `sha256:866bd13ed2038ba7e7190e840482bc27234c4afaf77be8cfa439ae088c1e4690`

Registry inspection and successful render do not prove either service starts.

## Redis Applied And Verified

`apply-redis.py` selects exactly nine namespaced Redis subchart resources from
the selected Flow output. It checks the root-owned bundle, content hashes,
actual DEV cluster, existing credential, app PV reservations and per-node CPU/
memory request headroom before initial creation. Existing resources require the
same bundle annotation, matching desired fields and the expected field manager.
It performs server dry-runs, applies without force-conflicts, verifies readback,
and leaves all non-Redis chart resources untouched. No Secret, PVC or PV is
created, replaced or deleted by this helper; the StatefulSet controller creates
claims for the already reserved app PVs.

Actual deployment completed with three ready pods at StatefulSet revision
`heterocloud-flow-dev-redis-node-6b97fd545c`:

| Pod Suffix | Node | Observed Role |
| --- | --- | --- |
| 0 | hetero-dev-1 | master |
| 1 | hetero-dev-2 | replica |
| 2 | hetero-dev-3 | replica |

`verify-redis.py` completed actual checks from the pods: authenticated local PING,
all three Sentinel quorum checks and matching primary discovery, cross-pod
contact to the returned primary address, `SET` followed by `WAIT 2 5000` on the
same connection, and matching reads on every replica. The unique probe key was
deleted and also had a60-second fallback TTL. Credentials were read from the
existing in-pod Secret mount and were not printed or put in command arguments.
This proves replication and current discovery, not failover under node loss.
An actual second `--apply` completed successfully with all three pod UIDs,
StatefulSet generation and update revision unchanged; no replacement rollout
was triggered by repeating the same bundle.

Delivery archive SHA256:
`9c76ee6d24da7c56ee3721955e3259b6fb5a67129d04271fd0e831ee6b8cce1b`.
Verifier source SHA256:
`6ae1314cc7d4f3cfebfbd5f15c47b8192b14b0d8ec0ec5a5840d32291ad297c8`.
Focused tests passed: four Redis admission cases and seven bundle publication/
namespace/check-failure cases. No routine full repository suite was run.

## Garage Applied And S3 Verified

`apply-garage.py` admits only the exact revision15 bundle hash above and selects
18 storage/discovery/layout resources. It excludes the Syouyu API Deployment,
API Service and API NetworkPolicy. Before mutation it checks the actual DEV
identity, existing credentials, all six reserved Garage PVs, database health,
per-node request capacity and existing resource ownership. It dry-runs every
object, establishes the CRD before consumers, then applies the StatefulSet and
layout Job without force-conflicts. No disk is formatted and no existing
database or tenant workload is changed. This is an initial guarded deployment,
not an Argo sync or a generic admission controller.

Actual three-node placement on 2026-09-11:

| Pod Suffix | Node | Metadata / Data |
| --- | --- | --- |
| 0 | hetero-dev-1 | dev-app-garage-meta-1 / dev-app-garage-data-1 |
| 1 | hetero-dev-2 | dev-app-garage-meta-2 / dev-app-garage-data-2 |
| 2 | hetero-dev-3 | dev-app-garage-meta-3 / dev-app-garage-data-3 |

All three pods became Ready at revision
`heterocloud-syouyu-dev-garage-859f9b894d`, and all six claims are Bound. Initial
CRD discovery saw a transient Kubernetes storage-initialization429, then
discovered and connected all three peers. The layout bootstrap completed;
the authenticated status probe confirmed a nonzero layout version and three
up nodes with storage roles. The chart requests replication factor3 and
consistent mode. This is not evidence of availability during node loss.

An actual second apply preserved all three pod UIDs, StatefulSet generation1
and update revision. The TTL-cleaned bootstrap Job ran again and reported
`Garage layout already matches the requested three-node layout`; it did not
change the layout or restart Garage.

`verify-garage.py` creates an isolated, short-lived probe pod and a policy that
adds only access to Garage's S3/admin ports for that unique probe. The admin
credential stays in its existing Secret mount; curl credentials use stdin,
not argv. The probe creates a unique bucket and a ten-minute access key scoped
to that bucket, performs authenticated S3 PUT/GET/content comparison/DELETE,
and deletes its key and bucket. The actual successful result confirmed all
three operations, both cleanups, and the existing PostgreSQL cluster still
at three ready instances. Probe pod/policy deletion uses UID preconditions.

Initial probes exposed two client-side readiness/protocol issues: an initial
connection from a newly created pod was refused before a later GET succeeded,
and adding an explicit signed-payload SHA256 header resolved the observed S3
HTTP400. The initial connection timing is consistent with asynchronous policy
reconciliation but its precise cause was not independently isolated.
Only the initial status GET is retried; mutation requests
are not blindly retried. Payload hashes are explicit for PUT and empty-body
GET/DELETE, following the [curl signing API](https://curl.se/libcurl/c/CURLOPT_AWS_SIGV4.html).
No server authentication or network isolation was relaxed. Failed-probe logs
are root-only in `/var/lib/heteronetwork-dev-garage-probes`; an externally killed
probe may need cleanup of its uniquely named bucket even after its key expires.

Deployment archive SHA256:
`91a89f8ab40eeeb468a5a25c68bec0125fa39fb0b4a1e48ad88d00383fe8e760`.
Deployment source SHA256:
`36af889532d42138b6a619ff7ccfa72dc0697cfd3efbf1deaa21eb7a6b9c8ad9`.
Successful verifier archive SHA256:
`f98377f77f10a9286371640f1ee80c30a89a27fafc7747c552f449e7b6d4f313`.
Verifier source SHA256:
`46aedc7452e2e96a8f6f936c340248e5ca5d5ed04edf299c33b17a9eaa02b408`.
The successful verifier is installed on DEV1 at
`/opt/heteronetwork-dev-garage-verify-f98377f7/verify-garage.py`.
Ten focused selection/admission tests passed. Full S3 compatibility, multipart
operations, application-level quotas and node-loss recovery remain unverified.

## Syouyu API Applied And Verified

The API phase uses the same immutable revision15 manifest. `apply-syouyu-api.py`
selects only its Deployment, Service and NetworkPolicy after checking the DEV
cluster, three ready PostgreSQL and Garage instances, preinstalled service
account, referenced Secret keys, verify-full database URL and initial per-node
request headroom including one extra replica. Existing objects must match the
bundle stamp and field manager; mismatches are not overwritten. The Garage
helper is hash-pinned and reused only for structural readback comparison.

Actual DEV rollout on 2026-09-11 completed with three API pods under ReplicaSet
`heterocloud-syouyu-dev-api-67b747b49c`, one per DEV guest. The database migrations
ran on application startup. `verify-syouyu-api.py` independently confirmed:

- `/health/ready` returned `{"status":"ready"}` on each of the three pods;
  this handler calls both PostgreSQL and Garage health checks.
- An unauthenticated `/v1/service-overview` returned401 on each pod.
- `_sqlx_migrations` contains successful versions1 and2.
- PostgreSQL reports TLS for all application-user client connections, including
  connections from each of the three API pod IPs.
- The application PostgreSQL cluster still has three ready instances.

An actual second apply preserved all three API pod UIDs, and the complete
verifier passed again afterward. Eleven focused admission tests also passed;
no full repository suite was run.

These HTTP checks execute against each pod's loopback interface. They do not
prove Cloud-to-Syouyu Service routing, authenticated provider operations, public
DNS/TLS, browser login, quota enforcement or failure recovery. The selected API
chart still has its PDB disabled and placement preferences rather than mandatory
anti-affinity; actual current spreading is not a permanent scheduling guarantee.
Those HA configuration gaps remain open for the complete environment rollout.

Deployment archive SHA256:
`3e83ad31046a8e256b50bda970190a56a1fa1c85ef030a9eba5779462e3bf1ac`.
Deployment source SHA256:
`c3c5df0f7af8f95a99137144c7d579558b6ed96b91f1188bc9aa9751c0f65ccb`.
Verifier archive SHA256:
`05a530e2650f57b848a9166b34517d2254799f792db2012fd092822eede3b2b7`.
Verifier source SHA256:
`2d86854d2a667a700a170566371e546188b00d74da09d2cb9a285f829b68def3`.
Installed verifier on DEV1:
`/opt/heteronetwork-dev-syouyu-api-verify-05a530e2/verify-syouyu-api.py`.

## Flow Runtime Attempt And Migration Fix

`apply-flow.py` selects the22 remaining Flow resources from revision15, excluding
the already deployed Redis subchart. It verifies the immutable bundle, actual
DEV identity, three ready database/Redis instances, referenced credentials and
per-node initial request capacity. It admits host networking only for the
selected Coturn deployment. All five deployments require three replicas.
Support resources are applied first; the migration must complete before any
Flow runtime Deployment is created. This is not a production rollout.

Actual admission initially rejected `metadata.annotations: null` in the Helm
output before mutation. The helper now normalizes missing/null annotations
while preserving hook annotations; tests cover this case. The corrected apply
installed the16 support resources and migration Job, but stopped at the migration
barrier. No API, matchmaker, signaling, LiveKit or Coturn Deployment was started
by this attempt. The existing Redis and PostgreSQL pods remained running.

The actual migration container exited during configuration parsing with:
`REDIS_URL or REDIS_SENTINEL_URLS is required`. The selected chart supplied
neither to the Job, despite supplying them to API/signaling. This happens before
database connection/migration in `flow-api migrate`; it was not a DB outage.

Flow commit `38d5c8805e4b477af3efd9090eaab2a49e53fded` fixes the Job template
to use the same backend and authentication settings as the API. The Redis
chart tests now include migration, with six passing cases including direct
external Redis and authenticated Sentinel. HN's15 focused Flow admission tests
also pass. The immutable replacement prerelease is `v0.1.21-dev.7`:
[release workflow34580135357](https://github.com/IPA-CyberLab/IPA-RS-HeteroCloud-Flow/actions/runs/34580135357).
It was observed in progress; no successful artifact or channel promotion is
claimed here. `deploy/releases/channels.json` remains revision15.

The known-invalid DEV migration was suspended using its exact UID and resource
version after checking its bundle annotation, missing Redis configuration and
zero successful completions. Job UID:
`b8f31a23-d5b8-4a27-bcd0-e3af56c552b1`.
Do not resume it unchanged: the old template cannot
succeed. The replacement requires a reviewed new release/bundle and deliberate
replacement of the immutable Job, not an in-place image or manifest overwrite.

Applied partial-bundle archive SHA256:
`2d0f233ff5510cf29c473223d878ebb461cbaeffe255eb1de1cf6c34e9798458`.
Installed helper on DEV1:
`/opt/heteronetwork-dev-flow-2d0f233f/apply-flow.py`.
Helper source SHA256:
`c9e9b35788e81970749321c7dbd23517f75aec8bffdb3b131505a55d5669aa31`.

`verify-flow.py` is prepared but has not run. It checks placement/readiness for
15 runtime pods,12 HTTP endpoints, three TCP TURN listeners, six migrations and
application DB TLS. It explicitly does not establish TURN allocations, WebRTC
data transport, public DNS or full client E2E. Its archive is staged only on the
physical host, not installed on DEV1:
`c90e04681a8801a3e28ce92914aadecc8231c429ac570421ae4840fabd2ba56f`.

`flow_transition.py` prepares admission for the specific dev6-to-dev7 repair.
Its CLI verifies the old manifest against the installed revision15 hash and
all input resource-file hashes, plus the explicitly supplied new manifest hash.
It requires revision16, the exact repair commit, unchanged site/cluster identity,
unchanged non-Flow components and unchanged other rendered application files.
The new Flow list must equal the old list with only four Flow image references,
one LiveKit image reference, and the migration's four Redis environment entries
changed. Redis values must match the API's existing values/Secret references.
Unrelated changes to resource specifications are rejected. Four focused fixture
tests pass, including negative cases for credentials, replicas, component and
identity changes. This checker is offline only: it does not suspend/delete Jobs,
apply Kubernetes resources, validate live ownership or authorize production.
It has not yet admitted actual dev7 artifacts; their release build was still
running when this transition check was added.

## Flow dev7 Actual Startup (2026-09-11)

The later release workflow34580135357 completed successfully. Channel revision16
selects Flow0.1.21-dev.7 at commit38d5c8805e4b477af3efd9090eaab2a49e53fded.
The previous section records the earlier failed attempt, not the current state.
The actual revision16 bundle passed the constrained transition checker; manifest
SHA256 is `3a6fb8239f19638765825c6363d5553beb317ebbf68ce88ed72faf30aa846011`.

The applicator replaced only the previously identified suspended migration Job,
with UID/resourceVersion preconditions. The new migration completed. Readback
now handles Kubernetes omitting empty EnvVar.value without accepting valueFrom
substitutions. All five runtime Deployments have3 Ready replicas, one per DEV
node: API, matchmaker, signaling, LiveKit and Coturn.

LiveKit initially failed because `turn.dev.heterocloud.example.test` did not
resolve. `deploy/dev/identity/configure-dns.py --flow --apply` adds a DEV-only
CoreDNS rewrite to the existing TURN Service, preserving the Keycloak rewrite.
The update checks the exact CoreDNS identity/content and uses compare-and-swap;
repeat identity-only runs preserve the Flow rewrite. No public DNS change or
workload restart was used. LiveKit recovered through its existing restart loop.

`verify-flow.py` passed12 HTTP checks,3 TURN TCP listener checks, all6 successful
migrations, and TLS for all observed application DB connections, including all9
Rust API/worker/signaling Pod addresses. Matchmaker health is checked from a
LiveKit Pod on a different node: its policy admits cluster Pods, not remote
node hosts. A preliminary Syouyu-origin probe was rejected; no network policy
was widened to make the checks pass.

Repeat runtime/DNS apply succeeded and the verifier passed again. All15 runtime
Pod UIDs matched the first successful verification; DNS reported no change.
The namespace-wide UID assertion did not pass because the completed migration
Job had expired and was recreated by apply. The new migration also completed;
this is not a claim that ephemeral Job identities remain stable.

Installed root-only DEV1 helpers:
- Runtime: `/opt/heteronetwork-dev-flow-50eb6221/apply-flow.py`, archive SHA256
  `50eb6221bd379d10014cf7229465052f9763218ca8c6d01f3286ef8cab76b18f`.
- DNS: `/opt/heteronetwork-dev-flow-dns-87c9746c/configure-dns.py`, source SHA256
  `87c9746ce44a317f825c2af4beb3d5428ac579a855934aad914cd7d51f5124cd`.
- Verifier: `/opt/heteronetwork-dev-flow-verify-a59af1bb/verify-flow.py`, SHA256
  `a59af1bb9a3466bceafdcf9ba0b52d516b43672386e806643a154e7e1b2789a5`.

This establishes internal startup only, not authenticated TURN allocations,
WebRTC data transport, public ingress, owner login or physical-host HA.
All three DEV guests still share one physical host. Production was unchanged.

## Cloud Actual Startup (2026-09-11)

`apply-cloud.py` admitted and applied the12 Cloud resources from the same
revision16 bundle. The selected Cloud release is0.1.71-dev.5, commit
`c81681b89b2151a9ae3214d045c938d38b8f74df`, image digest
`70a41870b9e5c986512f2665bceb5a4d079dd7e1e0958ac36751b95e7928b9b3`.
API, owner-console and worker each run3 replicas, one per DEV node. The API
rollout completes before the other two Deployments are applied.

The applicator verifies the exact bundle hash,12 resource identities, DEV
namespace, image pins, required anti-affinity, nonroot/tokenless pods, Secrets,
database target and per-node remaining requests. Unknown existing ownership or
spec changes are rejected. Kubernetes omits `hostNetwork: false` on readback;
only that specific default is normalized, not privileged flags or token mounts.
The first attempt stopped before any resources because the TLS volume mounts
all Secret keys rather than declaring items. That check now requires exactly
`tls.crt` and `tls.key` for that specific Secret.

Before application, the existing credential provisioner verified all7 Secrets
against retained seeds: zero created, no rotation and no seed regeneration.
Inspection of both senders and receivers confirmed all provider/principal
issuer and audience settings agree. Syouyu's provider audience is intentionally
`heterocloud-syouyu` on both sides, separate from its DEV principal audience.

`verify-cloud.py` passed15 HTTPS requests across the three API Pods, including
live/ready, login HTML, unauthenticated session rejection and OIDC initiation.
It validates the private CA chain and hostname while dialing each selected Pod,
then checks the exact DEV issuer/client/callback, S256 PKCE, state/nonce and
Secure/HttpOnly/SameSite transaction cookie. Owner readiness passed from a
different node's Flow Pod, without widening the owner ingress policy.
All15 SQL migrations succeeded and DB connections from all9 Cloud Pods use TLS.
Repeat application preserved all9 Cloud Pod UIDs and the verifier passed again.

Installed DEV1 runtime bundle: `/opt/heteronetwork-dev-cloud-e255a8c3`, archive
SHA256 `e255a8c36799c9ac26a092648493e00bcc7646ac4a4c39338afd846b3b87c25d`.
Verifier: `/opt/heteronetwork-dev-cloud-verify-c205e497/verify-cloud.py`, SHA256
`c205e497365e717c96e1d8c24cce5b30b6eecbce7c80d607eee7d58d21a2e50f`.
Fourteen focused applicator tests and four redirect-validation tests passed.

These are internal startup and OIDC initiation checks, not a completed owner
login or browser E2E. Worker readiness alone does not prove provider operations.
At this Cloud checkpoint Flash was still undeployed; its subsequent rollout is
recorded below. Registry integration is disabled, and external DEV
DNS/edge/owner TLS unfinished. No owner identity was fabricated or inferred
from its configured email; no sudo approval policy was activated.

## GVisor Installed And Executed

On 2026-09-11, `install-gvisor.py` installed the authenticated APT version
`20260907.0` on each of the three identified DEV guests. `gvisor-lock.json`
records the package metadata and the exact Flash installer source commit and
SHA256. The observed package SHA256 is provenance, not a claim that this wrapper
independently verified the downloaded Debian artifact against that field.

The installer checks guest machine identity, DEV cluster UID, all three ready
nodes, four healthy PostgreSQL clusters, containerd v3 configuration and
`KillMode=process`. It preserves the existing runc default and base configuration.
Each guest needed a containerd restart to load the runsc drop-in; all26 previously
running container IDs on each guest remained running afterward. No production
guest or tenant container was stopped. This is task preservation evidence, not
proof that all application requests succeeded throughout the change.

`verify-gvisor.py` then ran a bounded, nonroot, tokenless probe using the pinned
LiveKit image on each named guest with the runsc handler. All three probes
confirmed `Starting gVisor` in the sandbox kernel log before the corresponding
node received `flash.heterocloud.io/gvisor-ready=true`. The resulting `gvisor`
RuntimeClass selects only verified nodes. All probe Pods and temporary
RuntimeClasses were removed. The first DEV1 cleanup encountered a stale resource
version; rereading before UID-preconditioned deletion addresses that race.

Installer bundle on all guests: `/opt/heteronetwork-dev-gvisor-a6cfcb7c`, SHA256
`a6cfcb7cb6a8da9ffd53cd352b0246b075ec17779b418d01911d07b0e148cedc`.
Current verifier on DEV1: `/opt/heteronetwork-dev-gvisor-verify-b262de0d/verify-gvisor.py`,
SHA256 `b262de0dfbd6b8b536caccd5375b3615cf03366c37365ee13bfb6200f899e71b`.
The runtime is installed, but Flash tenant storage and end-to-end operations are
separate prerequisites; no tenant isolation or recovery result is implied.

## Flash Control Plane Applied And Verified

`apply-flash.py` admits the12 selected revision16 Flash objects and one pinned
HTTPRoute CRD from the existing Envoy chart version1.8.3. It requires the actual
DEV identity, all three verified runtime labels, provider public keys, exact
images, namespace boundaries, node-read-only ClusterRole, expected ownership and
per-node request headroom. No tenant object is created by this helper.

The initial readback stopped on empty CRD `status` fields packaged upstream;
`desired_crd` now removes only that server-owned top-level field without modifying
the original bundle. The actual retry completed all13 objects. On 2026-09-11,
API ReplicaSet `78bd688449` had three ready Pods, one per guest; controller
ReplicaSet `7b7f987b5c` had two ready Pods on DEV1 and DEV2. Required anti-affinity
is configured separately for both components.

`verify-flash.py` passed six HTTP live/ready checks, three unauthenticated401
checks using a structurally valid generation query, and six RBAC checks.
The service account can read nodes and create deployments/exec sessions in the
Flash workload namespace; it cannot read Cloud Secrets, create Cloud deployments
or create ClusterRoleBindings. Structured SelfSubjectAccessReview requests use
the raw API endpoint and normal service-account groups, avoiding kubectl's
unrelated CRD discovery requirement without adding controller permissions.
These checks are not a tenant network-isolation test or signed provider E2E.
An actual second apply preserved all five Flash Pod UIDs; all15 verification
checks passed again afterward without changing the deployment configuration.

Runtime on DEV1: `/opt/heteronetwork-dev-flash-2c651c87`, applicator SHA256
`2c651c87693a8a13feac710d942cf994d03d8b352f8deffdf254b286a544d7c3`.
Original bundle SHA256:
`069ae46f44be1a8b129502541af69f894984d266ae9f42656d967ad4962f0968`.
Verifier: `/opt/heteronetwork-dev-flash-verify-95855e8a/verify-flash.py`, SHA256
`95855e8a3ecaee3f457db3507a6b20ca45e550bb4f0625541000963c16057bac`.
Fourteen focused Flash admission tests and one sandbox Pod-shape test passed.

### Tenant Storage Dependency

The selected controller creates an RWX filesystem home PVC for each service.
Its current `dev-app-local` class is a static, node-local provisioner with only
the database, Redis and Garage claims reserved. It cannot provision Flash homes.
No node-local PV was relabeled RWX, persistence disabled, or tenant storage
claimed operational to bypass this missing dependency.

PROD uses Longhorn for homes and a separate CSI-S3/geesefs admin workspace mount.
DEV needs its own explicitly defined shared class, capacity admission, host
prerequisites and actual cross-node/gVisor persistence tests. Preserve the
requested replication: a single-replica storage shortcut would not establish HA.
The recorded64GiB app disks already reserve35GiB each for other services; free
space alone is insufficient admission because those directories lack quotas.
Longhorn must not enroll root disks or consume capacity committed to local PVs.
No Longhorn or CSI-S3 resources were installed during this control-plane step.

The next desired site configuration separates `flash_storage_class=dev-flash-rwx`
from `storage_class=dev-app-local`. This changes future renders only; the immutable
revision16 runtime bundle above remains unchanged and still points Flash at the
old class until a reviewed transition after shared storage verification.
The renderer rejects missing, invalid or local Flash class names. A class name
alone does not establish a provisioner or prove RWX support.

Fresh inspection after Flash startup found CPU request headroom of550m on DEV1,
550m on DEV2 and650m on DEV3, and memory request headroom of approximately1.55,
1.55 and1.68GiB respectively. All three app disks were mounted by their expected
UUIDs; all three guests lacked `mount.nfs`. Longhorn installation is therefore
preceded by capacity expansion and NFS prerequisite installation, not an
unbudgeted deployment into the remaining space. Longhorn uses NFS share-manager
Pods for shared filesystem access, as described in its
[RWX documentation](https://longhorn.io/docs/1.12.1/nodes-and-volumes/volumes/rwx-volumes/).

### Pinned Longhorn Preparation

`prepare-longhorn.py` verifies the Longhorn1.12.1 chart hash before offline Helm
rendering for the actual Kubernetes1.36.4 version. It accepts only the reviewed
`longhorn-values.yaml` profile and exact image inventory. Missing digest pins
produce an inventory but no manifest; complete pins produce a review-only bundle
in a new exclusive directory with provenance and content hashes. Preparation
does not install resources, grant deployment approval or enroll disks.

`longhorn-images.json` records all13 upstream image indexes inspected through
`docker buildx imagetools inspect` on2026-09-11. Each returned index included a
linux/amd64 manifest. The offline preparer deliberately reports that it has not
independently contacted the registry; that provenance field is not substituted
with an unsupported runtime or supply-chain trust claim.

The profile keeps three storage replicas and three replicas for every CSI
controller, hard CSI anti-affinity, two UI replicas and an explicit UI PDB.
Only V1 is enabled. It disables default-class creation, requires explicit labels
before default disk enrollment, and creates only the non-default `dev-flash-rwx`
class with Retain, ext4 and non-migratable filesystem semantics. The install
phase must still confirm that no disk-enrollment labels already exist. No root
disk or app data path is selected by this preparation.

Actual generated review bundle: `/tmp/hetero-dev-longhorn-k136-prepared`.
Chart SHA256: `c8cf4b35a9d872cd5f7e44fd26d8e6ac7c2abaee42f4e2f2a0b0ebbc6e3a6116`.
Manifest SHA256: `ddb9c51aa1968c1dce643bd2fff8146cc9711f212ca144d882f4f028213ec567`.
Provenance SHA256: `51f734f70c6dac6ee34ce058247e095104f231ba55addddf3d8fa47210367dcf`.
Nine focused preparation tests passed. The chart's advertised UI PDB values are
not consumed by a template, so the PDB is explicitly supplied as an extra object.
Longhorn resource sizing, privileged host prerequisites, scoped network access,
disk reservations, actual cross-node writes and failure recovery remain required
before Flash tenant storage can be considered available.

## Longhorn Controller Installation (2026-09-11)

All three DEV guests now have pinned `nfs-common=1:2.6.4-3ubuntu5.1`,
enabled iscsid and persistent iscsi_tcp loading. The guarded
`install-storage-prerequisites.py` changes only the two validated Ubuntu APT
source URIs from HTTP to HTTPS; HTTP fetches were slow or failed, while the
HTTPS package downloads completed in three to four seconds. Repeated apply
passed on all three guests without restarting containerd or removing existing
containers (28, 28 and 27 checked respectively). It does not format disks.

The preparer now emits `install-objects.json`, excluding every Helm hook,
including the destructive uninstall Job. Its SHA256 is
`e6a10cc588f2d97c82af3f98bf9981d2e5b43441d5be58fb37fe5950d873d7b2`.
`apply-longhorn.py` enforces DEV identity, explicit ownership, input hashes,
capacity admission, no disk enrollment and server-side readback. Kubernetes
omits the default PriorityClass globalDefault=false field; only that omission
is normalized for comparison. A true value still fails comparison.

Actual controller installation succeeded using
`/opt/heteronetwork-dev-longhorn-0a84b2e7` on DEV1. Subsequent verification
passed: six Deployments, three DaemonSets, 27 Ready Pods, pinned images, and
successful manager API requests from all three nodes. Each CSI controller has
three replicas; UI has two and the driver deployer has one. The initial
verification ran before dynamically created CSI Deployments existed; the
source apply helper now waits for their creation and rollout explicitly.
That additional wait has not yet been deployed to the recorded bundle.

No disks are enrolled and no tenant PVC has been provisioned. Three replicas
in the StorageClass do not yet establish working shared storage or HA.
Disk capacity reservations, actual gVisor cross-node RWX writes and recovery
remain unverified. All DEV VMs still share one physical host. PROD is unchanged.

## DEV RWX Disk Enrollment and Runtime Check (2026-09-11)

All three app filesystems were inspected through the guests: `/dev/vdb`, ext4,
67,049,664,512 bytes each, and the previously recorded filesystem UUIDs.
`prepare-longhorn-disk.py` rejects foreign mounts, insufficient capacity and
existing multipath mappings before disabling unused multipathd service/socket.
This follows the [upstream multipath guidance](https://longhorn.io/kb/troubleshooting-volume-with-multipath/).
Only the DEV guests were changed. Repeated apply passed on all three guests;
40, 40 and 39 existing containers were preserved, with no containerd restart.
The helper creates only the root-owned `longhorn` directory on the existing
filesystem. It does not format, remount or repartition anything.

`enroll-longhorn-disk.py` performs UID/resourceVersion-checked updates to the
local Longhorn Node. Each filesystem reserves 43 GiB: the existing 35 GiB of
app local-PV commitments plus 8 GiB headroom. Overprovisioning remains 100%,
minimum available percentage remains 25%, and degraded new-volume creation
is disabled. These are scheduling reservations, **not filesystem quotas**;
existing local directories and Longhorn snapshots can still grow. The
resulting nominal schedulable capacity is approximately 19.44 GiB per node,
before additional usage. Three-way replication does not triple logical capacity.

Actual root-owned guest helpers:

- `/opt/heteronetwork-dev-disk-4bcac59d/prepare.py`
- `/opt/heteronetwork-dev-enroll-a495ef50/enroll.py`

Enrollment and immediate repeated apply passed on every node, with the same
disk definitions. `verify-longhorn.py --enrolled` passed on DEV1 from
`/opt/heteronetwork-dev-rwx-e23f97e6`; it requires the explicit reserved disks,
Ready/Schedulable status and the admission settings, rather than ignoring disks.
The earlier controller-only verifier requires zero disks and is historical.

`verify-longhorn-rwx.py` then created one retained 1 GiB RWX fixture in
`hetero-dev-rwx-check`. Its three non-root, no-token, restricted gVisor Pods
were pinned to distinct DEV nodes, with deny-all Pod ingress/egress. All three
wrote unique values and all nine cross-node reads matched. One Pod was deleted
and recreated with a different UID; its three reads still matched. The Longhorn
volume was healthy with three running replicas on three distinct nodes.
All probe Pods were cleaned up; the fixture namespace, deny-all policy and PVC
remain for repeat verification. No warning events were present after the run.
PVC `shared` is Bound to PV `pvc-ca40fa77-68d3-4971-85d9-70011081bf70`.

This verifies actual gVisor RWX and Pod replacement persistence, not VM failure
recovery. The Flash controller still uses its earlier immutable runtime bundle
with `dev-app-local`; transition to `dev-flash-rwx` and a real signed tenant
operation remain required. Encryption/module readiness, snapshot space bounds,
node failure testing and physical-host HA are not established by this check.

## Flash Shared Storage Transition and Signed Creation (2026-09-11)

`migrate-flash-storage.py` verifies the immutable revision16 input hashes,
the complete original controller configuration, the DEV cluster identity and
three Ready/Schedulable reserved Longhorn disks. It changes exactly the
controller's `FLASH_PERSISTENT_STORAGE_CLASS` value using UID/resourceVersion
preconditions, from `dev-app-local` to `dev-flash-rwx`. It accepts repeated
execution only when the live controller still matches the reviewed old or new
configuration. The original bundle remains unchanged; for revision16 replay,
the storage migration follows control-plane bootstrap.

Actual helper: `/opt/heteronetwork-dev-flash-storage-12438bc6` on DEV1.
Initial apply changed the controller; repeated apply reported no change.
All three API Pod UIDs stayed unchanged. No tenant Pods or PVCs existed before
the transition. Controller ReplicaSet is now `656f9b5456`, with two Ready Pods
on DEV2 and DEV3. The existing Flash verifier passed six health checks, three
unauthenticated 401 checks and six RBAC checks after the transition.

`verify-flash-provider.py` then exercised the real Ed25519-signed provider API,
using only the DEV signer Secret in guest memory. It validates the matching
public key and restricts the request destination to the DEV ClusterIP range;
tokens are neither written to disk nor printed. The test service is private,
has no ports, disables workload egress, and requests one 100m CPU /128MiB
gVisor replica with a 2GiB image-inclusive disk budget.

Actual helper: `/opt/heteronetwork-dev-flash-provider-46c23bbb/verify.py`.
Service ID: `da8841e7-5621-4a8f-8730-8754cb321c79`.
The initial signed PUT returned the documented asynchronous operation-in-progress
503 and created the FlashService. Signed status polling then returned Ready with
runtime_class=gvisor, and the signed containers API returned one Running/Ready
Pod: `flash-da8841e7-5621-4a8f-8730-8754cb321c79-8696645b5c-p57hl`.
Its command checks the actual gVisor startup marker before sleeping.

This service is intentionally retained for subsequent Web Shell, generation
update, persistence and deletion checks. The current creation verifier refuses
an existing service ID rather than overwriting it; continuing the retained
fixture requires explicit identity/spec verification. The sleep command is
bounded to one hour, so readiness must be rechecked before further operations.
This does not establish browser login, user-facing Web Shell, public endpoints,
full CRUD or node-failure HA. No PROD resources were changed.

## Flash WebSocket, Update and Deletion Check (2026-09-11)

The retained test service was still Ready with one gVisor Pod and a Bound
1812Mi RWX home PVC. The exact service UID was
`dd74ad7d-3ba3-43c2-9fa0-888f3b68dea6`; the PVC UID was
`8955ede1-ea4b-40fb-9e9b-a03f9df94c7d`. The extended verifier validates this
fixture's scope/spec before operations. Its retained mode is deliberately tied
to that fixture UID; it is not a generic rerunnable lifecycle harness yet.

The actual Web Shell protocol was exercised through Flash's signed WebSocket
API, not kubectl exec. The client sent resize controls and binary terminal input,
disabled PTY echo and used split markers to avoid counting echoed input as output.
It wrote a random value into `/root/dev-provider-check`, synced it, and read it
back through a second authenticated WebSocket connection. A signed generation
update changed the Pod template; the replacement Pod had a different UID but
the same PVC UID, and a third WebSocket connection read the same value.

The first generation1-to2 run stopped because the deployed containers API returns
403 while observed_generation still lags the desired generation. The revised
verifier waits through the status API before requesting containers. It verified
generation2-to3 replacement persistence, then sent the signed delete request.
A second verifier bug mishandled kubectl's empty-list output with
`--ignore-not-found`; that flag is now used only for named resource lookups.
No Pod was forcibly restarted to work around either observation failure.

Final authoritative deletion audit passed through
`/opt/heteronetwork-dev-flash-delete-086b775d/verify.py --verify-deleted`:
the service, its Pods and PVC were absent, and repeated signed deletion returned
202. The successful WebSocket/update run used
`/opt/heteronetwork-dev-flash-exec-7e42bf72/verify.py`.
The runtime client is the unmodified websocket-client1.9.0 wheel, SHA256
`af248a825037ef591efbf6ed20cc5faa03d3b47b9e5a2230a529eeee1c1fc3ef`,
loaded from a verified root-owned path without changing the guest Python environment.

Flash source commit `1bd4250` changes only lagging observed generations from
Forbidden to NotReady; mismatched tenant/request scope and impossible future
observed generations remain forbidden. Both targeted diagnostics-scope tests
passed. This change is pushed but **not deployed**: the selected DEV image
remains0.1.30-dev.1. The Retain-policy PV/Longhorn volume cleanup has not been
verified. Browser rendering, user OIDC login, public networking and node-failure
HA are still outside these checks. PROD is unchanged.

## Completed Fixture Storage Reclamation (2026-09-11)

After signed service deletion, its home PV was Released with reclaimPolicy=Retain.
The associated Longhorn volume was detached, had no current/desired node and
still referenced the exact deleted fixture PVC. `cleanup-flash-probe-storage.py`
checks the known PV, PVC and Longhorn UIDs, namespace, claim name, CSI driver and
storage class, as well as absence of the service/Pods/PVC. It switches only that
PV's reclaim policy to Delete with UID/resourceVersion preconditions, then waits
for the regular CSI/Longhorn controllers to finish reclamation.

Actual helper: `/opt/heteronetwork-dev-flash-cleanup-bab2fa39/cleanup.py`.
Initial apply and repeated apply both passed. PV
`pvc-8955ede1-ea4b-40fb-9e9b-a03f9df94c7d`, its Longhorn volume, replicas and
engines are absent. The separate one-GiB cross-node RWX fixture remains, with its
original volume UID. No finalizers were modified and no host files were removed
manually. Two focused tests cover rejection of foreign/bound PVs and attached
or foreign Longhorn volumes. This cleanup is bound to the completed fixture's
recorded identities; generic repeatable lifecycle cleanup is still unfinished.

## Repeatable Flash Lifecycle Verification (2026-09-11)

`verify-flash-provider.py --lifecycle --websocket-wheel PATH` now creates a fresh
fixture and performs the entire signed lifecycle in one run. Unlike the older
retained-fixture mode, it captures each new PVC/PV/Longhorn UID from that run.
After API deletion it waits for Released/detached state, checks those identities,
and lets CSI reclaim the volume by changing only its reclaim policy to Delete.
It verifies that PV, volume, replicas and engines are gone; it never strips
finalizers. Existing service/PVC or retained PV identities block a fresh run.

Actual helper: `/opt/heteronetwork-dev-flash-lifecycle-bf223cc2/verify.py`.
Two sequential runs completed successfully against the still-running dev.1 image.
Each created a new service/Pod/PVC, performed three signed WebSocket checks,
updated generation1 to2, verified replacement-Pod data and PVC identity,
deleted the service/Pods/PVC, accepted repeated deletion, and reclaimed storage.
Both final results reported `volume_cleanup_verified=true` and `retained_pv=null`.
This removes the completed fixture's capacity leak on successful repeated runs;
an interrupted or failed run still deliberately requires inspection before reuse.

Flash dev.2 is now published and staged at channel revision17; release identity,
digest verification and selected-source rendering are recorded in
[FLASH_CANDIDATE.md](FLASH_CANDIDATE.md). The new image is not yet deployed.

## Flash dev.2 Runtime Activation (2026-09-11)

`upgrade-flash-dev2.py` applied the reviewed revision17 Flash image delta in DEV.
It hash-checks the old/new inputs, rejects any additional resource/spec change,
requires the already-applied shared-storage configuration, and uses
UID/resourceVersion preconditions for each Deployment patch. No image change
occurred on immediate repeated apply. The source includes a focused delta test.

Actual bundle: `/opt/heteronetwork-dev-flash-upgrade-bbb4faac` on DEV1.
All three API Pods and both controller Pods now use
`ghcr.io/ipa-cyberlab/ipa-rs-heterocloud-flash:0.1.30-dev.2@sha256:191c9c68251f7b578490b12fb18797f5f364b1124ae80fd14f457c42eb252cb2`.
The revised Flash verifier passed six health checks, three unauthenticated
rejections and six RBAC checks. Runtime placement and release provenance are
recorded in [FLASH_CANDIDATE.md](FLASH_CANDIDATE.md).

A fresh full lifecycle run on the new image succeeded: creation, signed Web
Shell write/read, generation update, replacement-Pod data readback, deletion,
idempotent repeated deletion and volume cleanup. The final result reported
three WebSocket checks, `retained_pv=null` and `volume_cleanup_verified=true`.
No existing DEV tenant Pods were present during the upgrade. This does not
prove uninterrupted updates of existing tenants, browser behavior or node-loss
HA. No PROD resources were changed.

## Remaining Deployment

Flash browser Web Shell and failure recovery, Cloud/Flow authenticated E2E, complete Syouyu integration, Flash
edge services, DEV Argo, registry, monitoring, DNS/TLS entry points, real owner
login and complete E2E/HA checks are not established by these steps. Bootstrap
and registry integrations currently remain disabled in the DEV overlays; that
is unfinished provisioning, not the requested final state. Complete resource
admission must include those dependencies and tenant headroom, not only the
earlier19.25-CPU core stack estimate. No production deployment or channel
promotion occurred here.
