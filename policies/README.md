# Lab gotcha policies

Kyverno CLI policies used by the Flux validation pipeline (`dagger call -m ci check --source=.`).
They run in **Audit** mode (`kyverno apply --audit-warn`): they never fail the build on their own.
The pipeline fails only when `flux build`, `helm template`, or kubeconform reports an invalid manifest.

Acknowledge an intentional gotcha by annotating the object:

```yaml
metadata:
  annotations:
    lab.mulac/accepted: pinned to thor because the local-path PVC and GPU live there
```

The report then lists that object as **known** rather than **new**. One annotation acknowledges every gotcha on that object.
