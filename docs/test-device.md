# Optional developer build

For the prebuilt R5 image, use [the ZimaOS setup guide](install-r5.md). The steps below reproduce the older local lab workflow.

For a quick look without Docker, use the [offline demo](../README.md#try-the-offline-demo). This guide is for reviewers with a disposable amd64 Linux or ZimaOS environment. Start from an extracted copy of this repository. Keep the source separate from runtime data.

## 1. Check the source

Run from the repository root with Python 3 and Node.js installed.

```sh
python3 -B r5/scripts/verify-package.py
node tests/demo.cjs
```

The verifier checks the exact file set under `r5/`. Keep build output, bytecode and test environments outside it. The Node check covers only the offline demo. See [the regression results](r5-review.md) for the separate application suite.

## 2. Review and build the local image

Inspect the [Dockerfile](../r5/ZimaShield/Dockerfile.native) and [service definitions](../r5/ZimaShield/Apps/ZimaShield/docker-compose.yml) first. On the isolated Docker host, use the application directory as the build context. These commands require Docker Engine and Compose v2.

```sh
docker version
docker compose version
docker build --file r5/ZimaShield/Dockerfile.native --tag zimashield-native:0.7.0-lab-r5 r5/ZimaShield
docker image inspect zimashield-native:0.7.0-lab-r5 --format '{{.Id}}'
```

Record the resulting image ID. The lab generator sets the pull policy to `never`. Verify that the exact ClamAV, nginx and ntfy images listed by digest in the generated definition are present on the test host before import. Do not substitute a floating tag or the private R4 image.

## 3. Prepare the device-specific definition

Open the downloaded [pairing utility](../r5/ZimaShield/Pair-ZimaShield.html) locally. Keep the one-time code private. Only its installer digest belongs in the generated definition.

```sh
python3 -B r5/ZimaShield/native/lab_compose.py --help
```

Use the [lab generator](../r5/ZimaShield/native/lab_compose.py) on a disposable installation with no existing ZimaShield lab project. Review these inputs before generating anything.

| Option | What to supply |
| --- | --- |
| `--lan`, `--cidr` | An address assigned to the intended private interface and its actual narrow LAN range. Verify port 8099 is available. |
| `--subnet` | A private Docker subnet that does not overlap any host routes or Docker networks. |
| `--roots` | A dedicated parent of seven pre-existing synthetic folders named `downloads`, `incoming`, `construction`, `documents`, `gallery`, `media` and `photos`. These are test slot identifiers. |
| `--state` | A separate, fresh persistent directory outside the scan roots. Never use a production state directory. |
| `--digest` | The 64-character installer digest. Keep the original pairing code for the browser wizard. |
| `--out` | A private file outside the checkout. Keep this device-specific output out of GitHub. |

Check the generated file with Docker Compose validation before import. Review the nine services, seven read-only storage bindings, private listener and image identities. The Docker collector has access to the host Docker socket. Treat it as privileged even with a read-only mount. Keep the dashboard isolated from the socket. [Docker Engine security](https://docs.docker.com/engine/security/)

## 4. Import and verify

Follow the [graphical import walkthrough](../r5/docs/INSTALLATION.md). Verify the CA fingerprint from a trusted source before enrolling it. Stop if the browser reports a certificate mismatch. Complete owner setup, save the recovery code and verify actual scan records using synthetic folders. For optional alerts, confirm delivery on the [Android device](../r5/docs/ANDROID-NTFY.md).

If the graphical installer tries to download the local-only image, stop and record the failure. Never put GitHub credentials in Compose. Review [known limitations](../r5/docs/RELEASE-NOTES.md) before testing upgrades. Preserve a disposable host snapshot for rollback. Do not use an existing production installation for this trial.
