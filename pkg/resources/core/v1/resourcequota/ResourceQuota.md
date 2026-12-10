## Validation Checks

The checks apply only to user-initiated requests.
Rancher-initiated requests bypass the validation.

### On delete

A rancher-managed resource quota cannot be deleted by users.

### On create and update

A rancher-managed resource quota cannot be created or modified by users.
The status of any resource quota, managed or not, can only be modified by the `resourcequota-controller`, the API server, and `harvester` (in `harvester-system`) service accounts.
The `harvester` service account can also modify it, to support Harvester's quota auto-scaling during VM migration.

Neither is it possible to promote an unmanaged resource to rancher-managed.
