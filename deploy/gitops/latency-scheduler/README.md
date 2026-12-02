# Place a Pod by latency

Register the TCP port of a selector-backed Kubernetes Service for measurement.
The following example registers an existing Service named `database` in
`platform`. Its Service port must already have the name `postgres`.

```yaml
metadata:
  namespace: platform
  name: database
  labels:
    scheduling.heteronetwork.io/probe: "true"
  annotations:
    scheduling.heteronetwork.io/probe-ports: "postgres"
```

Set the target and the maximum TCP round-trip time in the Pod or in a
Deployment's `spec.template`:

```yaml
metadata:
  annotations:
    scheduling.heteronetwork.io/latency-target: platform/database:postgres
spec:
  containers:
    - name: app
      image: example.com/app:1
      resources:
        requests:
          cpu: 200m
          memory: 128Mi
          scheduling.heteronetwork.io/latency-ms: "12"
        limits:
          scheduling.heteronetwork.io/latency-ms: "12"
```

Use `service:port-name` for a Service in the Pod's own namespace. The
extended resource takes a whole number from 1 to 999 and goes on one
application container. Each Service can opt in multiple named TCP ports with
a comma-separated annotation.

The same kube-scheduler process checks CPU, memory, volumes, affinity, and
taints, then rejects candidates with missing, stale, or over-budget RTT. RTT
scores favor closer nodes among the remaining candidates. Kubernetes retries
waiting Pods as measurements recover. Running Pods retain their placement.

A regular Pod on each workload node measures TCP connection time to the
Service's ClusterIP every five seconds. The scheduler uses the largest of the
three most recent successful samples. Each extender refreshes its snapshot
independently, so a new measurement reaches the replicas on their next refresh
cycles. This measures the route to the TCP
listener, including Kubernetes service routing. An application proxy behind
that listener and workload-specific NetworkPolicies can affect application
traffic separately.

Operators can inspect current measurements through the Kubernetes API:

```shell
kubectl get --raw /api/v1/namespaces/kube-system/services/heteronetwork-latency-extender/proxy/metrics
```

The scheduler extends the existing kubeadm-managed kube-schedulers using the
Terraform `latency_scheduler_configuration` resource. The service accounts
have read-only discovery access. Native Pods enter the existing scheduling
queue and latency requests select an additional profile through admission.
The feature uses recent node-to-service probes, so its probe rate is
independent of the number of Pending Pods.
