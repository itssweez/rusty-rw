# rusty-rw

Remnawave Node rewritten in Rust.

## Build the image

Run this next to your Compose file on the node host. For a fresh install, start in an empty directory.

```sh
git clone https://github.com/itssweez/rusty-rw.git
./rusty-rw/scripts/build-image.sh -t rusty-rw:local ./rusty-rw
```

## Replace an existing Remnawave node

Edit the `remnanode` service in your Compose file. Keep your `SECRET_KEY`, `NODE_PORT` and network settings. If you already have a `volumes` list, append the new mount to it.

```diff
 services:
   remnanode:
-    image: remnawave/node:latest
+    image: rusty-rw:local
+    stop_grace_period: 15s
+    volumes:
+      - ./rusty-data:/var/lib/rusty
```

Give Rusty its own data directory. Replacing the node disconnects active clients.

```sh
mkdir -m 700 rusty-data
docker compose config --quiet
docker compose up -d --no-deps --pull never remnanode
```

Check that the node comes back online in the panel. To roll back, undo the Compose changes and rerun the `up` command.

### Custom Dockerfile

If you build on top of `remnawave/node`, switch to `FROM rusty-rw:local` and keep Rusty's default entrypoint. In Compose, keep your own image name and add the data mount above. If Compose builds the image, run `docker compose up -d --no-deps --build remnanode`.

## Fresh install

```sh
cd rusty-rw
mkdir -m 700 data
install -m 600 .env.sample .env
```

In `.env`, set `SECRET_KEY` to the key from the Remnawave panel. If your node uses a port other than `2222`, update `NODE_PORT` to match.

```sh
docker compose up -d --pull never
```

---

Based on [remnawave/node](https://github.com/remnawave/node) and [dushnilin/tachyon-core](https://github.com/dushnilin/tachyon-core).

100% ai code
