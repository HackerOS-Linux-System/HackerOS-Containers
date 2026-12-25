# HackerOS Containers (`hco`)

A container manager for HackerOS written in **H#**, built on two [bit](https://github.com/bit-io/bit) libraries:

| library | what hco uses it for |
|---|---|
| [`container`](https://github.com/bit-io/container) | OCI images, local store, registry pull/push, Containerfile builds, the native runtime (namespaces, pivot_root, cgroups, bridge networking), container state |
| [`colors`](https://github.com/bit-io/colors) | the whole CLI: gradient banner, aligned tables, status badges, usage bars, themed messages (colours switch off automatically when stdout is not a terminal, or with `NO_COLOR` / `--no-color`) |

On top of them hco adds pods, restart policies, hardening presets, seccomp profiles, declarative stacks, health checks, an event log, a REST API and Prometheus metrics.

## Build

Needs the H# **edition 2027** toolchain, `g++` and the libseccomp headers and static library (`apt install libseccomp-dev`). Runtime tools: `util-linux`, `iproute2`, `iptables`; `jq` and `socat` for the API.

`Bit.hk` takes the `container` library from `../container` (keep both directories side by side), because this version of hco needs the changes made there.

```sh
bit build          # reads Bit.hk, installs container + colors, builds a static binary
cache/build/release/hco doctor
```

`Bit.hk` uses the current format (`[edition]`, `[layout]`, `[build] link => static`, `[default-build]`, `[dependencies]`, `[commands]`, `[hooks]`). Handy commands: `bit check`, `bit install-local`.

## Quick tour

```sh
hco pull alpine:3.20
hco run -d --name web -p 8080:80 -m 256m --restart on-failure --preset web nginx:alpine
hco ps
hco stats                 # live CPU / memory bars
hco logs -f web
hco exec web sh
hco inspect web
```

### Commands

| area | commands |
|---|---|
| containers | `run` `create` `start` `stop` `restart` `kill` `rm` `ps` `logs` `exec` `inspect` `commit` `top` `stats` `wait` `rename` `port` `health` `prune` `supervise` |
| images | `images` `pull` `build` `rmi` `tag` `history` `save` `load` `import` `push` `login` `logout` `image …` |
| pods | `pod create / ls / inspect / start / stop / restart / rm`, `hco run --pod NAME` |
| volumes | `volume create / ls / inspect / rm / prune` (`-v name:/path`) |
| network | `network ls / inspect / attach / detach` (CNI via `cnitool`), `port` |
| stacks | `up` / `down` with a `.hk` file ([example](examples/hco.hk)) |
| security | `preset ls / show`, `seccomp ls / show / install / run` |
| service | `serve`, `api token`, `tls init / show`, `metrics` |
| system | `generate systemd` `doctor` `info` `df` `events` `config` `system prune` `completion bash|zsh|fish` `version` |

Global options (before the command): `--root DIR`, `--driver vfs|overlay`, `--no-color`.

`hco ps --format json [-s] [--filter name=NAME]` prints machine-readable output; `hco commit CONTAINER IMAGE` saves a container as an image (volumes and tmpfs are left out). Isolator uses both.

### Run options

`-d -it --device /dev/PATH --shm-size SIZE --tmpfs PATH[:SIZE] --network-alias NAME --rm --name --hostname -w -u -e -v -p -m --cpus --pids-limit --cpu-shares --read-only --privileged --network bridge|host|none|slirp --entrypoint --cap-add --cap-drop -l --env-file --restart no|on-failure|always|unless-stopped --pod --preset --health-cmd --health-interval --seccomp`

Presets (`hco preset ls`): `hardened` (read-only rootfs, all capabilities dropped, 512 pids), `strict`, `web`, `batch`.

### Restart policies

Policies are applied by `hco supervise` (`hco supervise --once` for cron, or the `hco-supervisor.service` unit). Restarts back off exponentially (2 s up to 5 min). The supervisor also runs health checks every `--health-interval` seconds; three failures in a row restart a container that has a restart policy.

### Seccomp

Containers get the `default` profile (libseccomp) unless they are `--privileged`. Choose with `--seccomp default|strict|no-network|unconfined|NAME|FILE.json`. `exec` uses the same filter. Custom OCI JSON profiles may list syscall names only; rules with `args` are rejected.

### Pods and names

Containers of one pod or stack reach each other by container name and `--network-alias` (kept in `/etc/hosts`). `hco pod create NAME --share-net -p 8080:80` also gives them one network namespace (localhost); ports are then published on the pod.

### systemd

```sh
hco generate systemd web > /etc/systemd/system/hco-web.service
```

### Stack files

```
! hco.hk
[stack]
-> name => shop

[db]
-> image => postgres:16-alpine
-> restart => always

[web]
-> image => nginx:alpine
-> publish => 8080:80
-> depends_on => db
```

`hco up` creates a pod named after the stack and starts the services in dependency order, waiting for dependencies that have a `health_cmd` (`health_timeout`, default 60 s). Services find each other by service name. The pre-2026 `key = value` form is still read.

## REST API

Compiled H# has no HTTP server, so the API is served the Unix way: a listener runs `hco api-conn` once per connection (stdin/stdout).

```sh
hco api token                      # create / show the bearer token
hco serve --bind 127.0.0.1:7443    # needs socat; add --tls after `hco tls init`
curl -H "Authorization: Bearer $(hco api token | tail -1)" http://127.0.0.1:7443/containers?all=1
```

Endpoints: `GET /health` (no auth) `/version` `/metrics` `/containers` `/containers/<id>` `/containers/<id>/logs` `/images` `/pods`, `POST /containers/<id>/start|stop|restart|kill`, `POST /images/pull` (`{"image":"alpine"}`), `POST /containers` (`image`, `name`, `command`, `env`, `publish`, `memory`, `cpus`, `restart`, `start`; no volumes or privileged mode), `DELETE /containers/<id>`.

With systemd: install `services/hco-api.socket` and `services/hco-api@.service` (socket activation, `Accept=yes`).

## State

The `container` library keeps images and container state in its store (`/var/lib/container`, or `CONTAINER_ROOT`). hco keeps its own small files in `<store>/hco/` (metadata, pods, event log, TLS, seccomp, API token) — no database is needed.

## Layout

```
src/main.h#       dispatcher, help
src/ui.h#         colors-based CLI toolkit (banner, tables, badges, bars)
src/args.h#       argument parser
src/backend.h#    store helpers on top of the container library
src/ctrcmd.h#     lifecycle, ps, logs, exec, inspect, health, supervisor
src/imgcmd.h#     image commands
src/pod.h#  volume.h#  netcmd.h#  cni.h#  stack.h#  config.h#
src/metrics.h#    stats, top, Prometheus
src/seccmd.h#  sandbox.h#  tls.h#  api.h#  system.h#  generate.h#
src/db.h#  validation.h#  logging.h#  utils.h#
services/         systemd units
examples/hco.hk   example stack
```

## Notes

* Most operations need root (mounts, cgroups, bridge networking); `hco doctor` shows what is available.
* `hco seccomp run ID` runs a created container through `crun`/`runc`; it needs `--driver vfs`.
* Rootless mode (`--network slirp`, needs `pasta` or `slirp4netns`; cgroup v2 delegation for limits) is experimental and untested.
