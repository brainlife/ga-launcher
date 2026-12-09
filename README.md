<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/brand/brainlife-mark-on-dark.svg">
    <img src=".github/brand/brainlife-mark-on-light.svg" alt="brainlife.io" width="140">
  </picture>
</p>

<h1 align="center">ga-launcher</h1>

<p align="center">
  Start a Jupyter notebook next to your brainlife.io project data.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Status-active-brightgreen.svg" alt="Status: active">
  <a href="https://brainlife.io"><img src="https://img.shields.io/badge/brainlife.io-site-3b9fd0.svg" alt="brainlife.io"></a>
  <a href="https://brainlife.io/docs"><img src="https://img.shields.io/badge/Docs-brainlife.io%2Fdocs-005981.svg" alt="Documentation"></a>
  <a href="https://doi.org/10.1038/s41592-024-02237-2"><img src="https://img.shields.io/badge/DOI-10.1038%2Fs41592--024--02237--2-e57536.svg" alt="Nature Methods paper"></a>
</p>

## 🧠 At a glance

| | |
|---|---|
| 🧭 **What** | [ABCD-spec](https://github.com/brainlife/abcd-spec) App (`start.sh` / `status.sh` / `stop.sh`) behind the brainlife.io Analysis tab: starts an allowed `jupyter/*` or `brainlife/*` container on a free port with a random token, mounts the project's data and the staged notebook |
| 📦 **Containers** | Images defined in `containers/` (`dipy`, `octave`) |
| 🔌 **Mounts** | Project data, S3 and DANDI (`dandifs.py`) |
| 🕰️ **Last change** | 2026-09-11 |

## 🚀 How it runs

`config.json` names the project, the container (for example `brainlife/ga-dipy:…`), the group and the notebook to stage; see [`config.json.sample`](config.json.sample).

```bash
./start.sh     # validate the container, find a port, start Jupyter with a token
./status.sh
./stop.sh
```

Startup runs in `launch_container.sh` so preparing storage does not exceed the
orchestrator's start-hook deadline. The status hook checks Docker's running state
and the complete public notebook URL, discards the HTTP response body, and reports
storage preparation or startup failures separately. Stopping a pending launch
cancels it before a notebook can be left running in the background.

## Scoped S3 storage

Set resource environment `BRAINLIFE_SCOPED_S3=1` only after installing the host
helpers below. Scoped resources require authenticated project and output mounts;
they do not fall back to anonymous S3 access. Other resources retain the original
best-effort public mounts. Bootstrap metadata can be fetched without a JWT for
ordinary public tasks; a configured real JWT is still used and authentication
failures are never retried anonymously. Remove placeholder `TOKEN` credentials.

The credential issuer runs inside the existing Warehouse container on
`prod-api-1`. It verifies the resource, live job, authoritative project/group
mapping, owner access, and required data agreements before issuing a two-hour STS
session. The session permits reading that project's archive and reading/writing
that job's output prefix. Explicit session denies prevent bucket policies from
granting access to other projects or archive writes. CMC is a separate public,
read-only mount. Long-term AWS keys stay on the API server.

The relay checks authorization every 15 seconds and refreshes sessions after
30 minutes. Only temporary credentials cross a dedicated SSH connection; they are
installed atomically in root-only files on the GA host. Its private key stays at
`/var/lib/brainlife-ga-relay/id_ed25519` on the API host. The matching authorized key
on the GA host must use `restrict`, `from="10.0.18.41"`, and the forced command
`/usr/local/sbin/brainlife-ga-receive-ssh`. This key can only deliver credentials,
inspect expiration status, and revoke renewal files; it cannot open a shell.
Revoked jobs lose their renewal files, while already issued sessions can remain
valid until their two-hour expiration. The credentials are never mounted into
notebooks or returned by the public bootstrap API.

Before delivering a session, the issuer conditionally creates a zero-byte S3
directory marker at `tasks/<task-id>/` using that scoped session. This lets an
empty output folder mount successfully; existing objects are never overwritten.
For an empty project archive, the scoped session first checks its exact prefix.
The API then creates a missing directory marker with its existing storage
credentials. Those credentials stay on the API server, and the notebook session
retains read-only archive access. Empty projects can therefore start normally.

The S3 archive mount contains that project's S3 objects. `/input` and
`/notebook/input` contain group-analysis secondary outputs when available. Other
primary archive backends are available through the notebook download helper.

## Download archived datasets

Open `Brainlife Dataset Downloads.ipynb` in the notebook, or run:

```python
import sys
if '/opt/brainlife' not in sys.path:
    sys.path.insert(0, '/opt/brainlife')
import brainlife_data as data

page = data.datasets()  # This notebook's project, up to 100 datasets.
page['datasets']
# data.download('DATASET_ID', directory='data')
```

Use `data.datasets(cursor=page['next_cursor'])` when `next_cursor` is not `None`.
Downloads use Warehouse's configured archive backend and safely extract tar,
gzip, or ZIP into `data/<dataset-id>/`. Existing destinations are preserved.
Each download defaults to 20 GiB downloaded and extracted, and 100,000 entries;
increase `max_download_bytes`, `max_extracted_bytes`, or `max_files` explicitly
when needed. External providers without an archive-download handler return a
clear unsupported-backend error.

The read-only `/opt/brainlife` helper reads a renewable capability from the
separate read-only `/run/brainlife` directory. It never receives STS credentials
or a general user/service JWT. Warehouse accepts the capability only at
`/ga/datasets`, rechecks live task/project membership and agreements per request,
and restricts both listing and downloads to that project. Revocation removes the
capability file; active requests are authorized when they start.

Install `dataset_capability.js` alongside the issuer, and `notebook_access.py`
alongside the GA host helpers. Install `brainlife_data.py` and
`archive_download.py` under `/usr/local/lib/brainlife-ga/notebook/` as root-owned,
non-writable library files. Deploy Warehouse's `ga-datasets` route and narrow
dispatcher export, then refresh existing sessions and enable resource environment
`BRAINLIFE_DATA_ACCESS=1`. Existing notebooks can receive these directory mounts
without restarting their kernels; future notebooks include the helper on
`PYTHONPATH` automatically.

| Host | Installed files |
| --- | --- |
| API | `issue_credentials.js` and `credential_policy.js` in the Warehouse bind mount's `bin/` directory |
| API | `relay_credentials.py` in `/usr/local/lib/brainlife-ga/`; credential service and timer in `/etc/systemd/system/` |
| GA | `ga_mounts.py` and `attach_mounts.py` in `/usr/local/lib/brainlife-ga/` |
| GA | `brainlife-ga-mounts`, `brainlife-ga-credentials`, and `brainlife-ga-receive-ssh` wrappers in `/usr/local/sbin/` |
| GA | Validated `brainlife-ga-credentials.sudoers` in `/etc/sudoers.d/` |
| GA | Mount recovery service and timer in `/etc/systemd/system/` |

Install these files as root-owned and not writable by notebook users. The mount
wrapper is the only new sudo command granted to `brlife`; it validates the task ID
and work directory against trusted issuer metadata. Root-owned mount sources are
under `/var/lib/brainlife-ga/mounts/<task-id>/`. They appear inside the notebook as
`/mnt/s3/archive/<project-id>` (read-only), `/mnt/s3/tasks/<task-id>` (read/write),
and `/mnt/s3/CMC` (read-only).

Use s3fs **v1.97**, commit `0d96734dade0546a949932b56cdb5c8dd5f54e9b`, installed at
`/opt/brainlife-ga/s3fs/bin/s3fs`. Build it with OpenSSL and libfuse3. Build the
credential provider separately:

```sh
c++ -std=c++14 -O2 -fPIC -shared -fvisibility=hidden -pthread \
    credential_file.cpp -o libbrainlife-ga-credentials.so
```

Install the provider as
`/opt/brainlife-ga/lib/libbrainlife-ga-credentials.so`. The old s3fs 1.90 client
does not reload rotated credential files. The new provider reopens the root-owned
file when s3fs refreshes its session. `compat_dir` ensures mount checks use the
authorized prefix rather than requiring a bucket-wide listing.

The storage IAM user needs the additional permission in
[`issuer-iam-policy.json`](issuer-iam-policy.json). If the bucket denies embargoed
reads except for specific principal ARNs, its authorized-principal condition must
also recognize `arn:aws:sts::254319122668:federated-user/ga-*`. Preserve the embargo
condition and other principals; the per-job session policy remains the access
boundary. Do not make embargoed objects public to enable mounting.

After installing and testing a renewal cycle, enable
`brainlife-ga-credentials.timer` on the API host and
`brainlife-ga-mounts.timer` on the GA host. Mount recovery uses Linux's mount API
(kernel 5.12 or newer) to attach storage to running notebooks without restarting
their kernels. Do not enable mount-namespace isolation for the GA recovery unit:
Docker must be able to see its host mounts. The recovery service uses
`KillMode=process` so its s3fs daemons continue serving notebooks after each
reconciliation exits. It stays inactive between runs (`RemainAfterExit=no`) so
the timer can run again. Stopping this service or its timer stops reconciliation;
it does not unmount storage or stop notebooks. Retire a task's mounts explicitly
after its notebook has stopped.

Check `journalctl -u brainlife-ga-credentials.service` and
`journalctl -u brainlife-ga-mounts.service` for sanitized renewal and attachment
results. Verify actual object reads and temporary output writes; a mountpoint or
successful directory listing alone does not prove object access.

## Tests

Tests require Python 3.10+, Node.js 18+, `jq`, Bash, and a C++14 compiler. They mock
AWS, Docker, SSH, and privileged mount operations; they do not touch production.
Run the provider tests as root on Linux as well to exercise ownership checks.

```sh
python3 -m unittest discover -p 'test_*.py'
node --test credential_policy.test.js issue_credentials.test.js
bash -n start.sh launch_container.sh status.sh stop.sh fetch_bootstrap.sh
```

## 🔗 Related

[ga-octave](https://github.com/brainlife/ga-octave) · [pybrainlife](https://github.com/brainlife/pybrainlife) (library used in the notebooks) · [amaretti-next](https://github.com/brainlife/amaretti-next)

## 📚 Citing

If you use brainlife.io in your work, please cite:

> Hayashi S, Caron BA, Heinsfeld AS, et al. brainlife.io: a decentralized and open-source cloud platform to support neuroscience research. *Nature Methods* 21:809–813 (2024). [doi:10.1038/s41592-024-02237-2](https://doi.org/10.1038/s41592-024-02237-2)

## 🤝 Contributing

Issues and pull requests are welcome in this repository. For help using brainlife.io, see the [documentation](https://brainlife.io/docs).

## ⚖️ License

This repository does not include a license file yet.

<p align="center"><sub>brainlife.io · Brain data across scales. One place to analyze, share and publish it. · The University of Texas at Austin</sub></p>
