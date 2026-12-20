# skills-disabled

These skill packs are kept out of the loaded tree on purpose. This deployment is
used for web application testing only: the packs below cover Active Directory,
Kubernetes, mobile/firmware reverse engineering, IoT/OT and SATCOM, and shipping
them only gave the router more names to choose from and the worker more
capabilities it does not have.

Move a directory back under skills/ to re-enable it (the panel loads every
skills/<name>/SKILL.md on start), and add any executable it needs to
Dockerfile.worker plus defaultWorkerCommands in agent/worker.go.
