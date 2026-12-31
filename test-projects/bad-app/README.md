# bad-app (Phase 4 gate fixture)

Pins package versions with published advisories, so `usdk install` must stop before downloading anything:

- `minimist@1.2.5`: GHSA-xvch-5gv4-984h, critical (prototype pollution)
- `pyyaml==5.3`: GHSA-6757-jp84-gxfx and GHSA-8q59-q68h-6hv4, critical (arbitrary code execution)
- `lodash@4.17.15`: several high and moderate advisories (reported, not blocked at the default level)

Don't use these versions anywhere else.
