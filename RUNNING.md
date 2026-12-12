# Running pq-sacp, step by step

These steps assume a Linux server you reach over SSH. They also work on a
local Linux or macOS machine (macOS skips the measured-link experiment).
Nothing needs root, except the optional measured-link experiment (step 6).

**GPU:** not used. All cryptography runs on the CPU, as it would on the agents
being modelled. Running on a GPU server is fine; its CPU is what gets measured.

## 1. Check the server

```bash
ssh you@server
python3 --version     # 3.12 or newer; if older, setup tells you how to fix it
ldd --version         # glibc 2.28 or newer (RHEL/Rocky 8+, Ubuntu 20.04+)
git --version
gcc --version         # or: cc --version
nproc                 # CPUs you may use
uptime                # load average: ideally well below nproc
which tmux screen     # one of them keeps the run alive if SSH drops
```

`cmake` and `ninja` are not needed system-wide: setup installs them into the
project's virtual environment if they are missing.

## 2. Get the code

```bash
cd ~
git clone https://github.com/aMorteza/pq-sacp.git
cd pq-sacp
```

If the repository is private, GitHub asks for a username and a password; the
password must be a personal access token (GitHub → Settings → Developer
settings → Personal access tokens → Fine-grained token with read access to
the repository).

## 3. Set up (once)

```bash
bash scripts/setup.sh           # creates .venv, installs, builds liboqs
source .venv/bin/activate       # in every new terminal before using python
```

Setup finds Python 3.12 or newer by itself, installs the exact package
versions in `requirements.txt` (the versions the published results used) and
ends with `10 suites: C HK H PQ PQ44 PQ87 HQ SLH SLHf FN`.

If the server only has an older Python, setup stops and prints the fix. No
root needed:

```bash
python3 -m pip install --user uv
~/.local/bin/uv python install 3.12
bash scripts/setup.sh                    # now finds Python 3.12 itself
```
 To leave
the environment later, type `deactivate`. The `make` targets use `.venv`
even when it is not activated.

## 4. Check that everything works (4 minutes)

```bash
make test-fast        # about 30 seconds, must end with "passed"
make smoke            # every experiment at tiny sizes, about 3 minutes
cat results/smoke/report/FINDINGS.md
```

The smoke numbers are meaningless at that size; this step only shows that the
pipeline runs on this machine.

## 5. Prepare for the measurement

Timings are only as good as the machine is quiet.

* Check `uptime` and `top` (or `htop`): if other users' jobs keep the load
  near `nproc`, pick a quieter time or another machine. The run records the
  load average at the start and after each experiment, and warns in `run.log`
  if the machine is busy.
* GPU training jobs from other users also use CPU for data loading; check
  `nvidia-smi` and `top` for them.
* If you have sudo, fix the CPU frequency:
  `sudo cpupower frequency-set -g performance`. Without sudo you cannot; the
  governor is recorded in `environment.json` and stated in FINDINGS.md, so
  report it as a limitation (with `powersave`, the processor still boosts
  under load, but microsecond timings vary more).

## 6. Run the study

Start a `tmux` session so the run survives a dropped SSH connection:

```bash
tmux new -s sacp
cd ~/pq-sacp && source .venv/bin/activate
sudo -v               # optional: only if you have sudo (enables measured links)
make final            # = python -m bench.run --preset final
```

Detach with `Ctrl-b` then `d`, and log out if you like. Later:

```bash
ssh you@server
tmux attach -t sacp                       # back to the run
tail -f ~/pq-sacp/results/final-*/run.log # or just watch the log
```

The run, in order: full test suite (the run stops if a test fails) →
primitives → handshakes → loopback TCP → record layer → attribution → link
model → measured links (netem) → availability simulation → throughput →
report. On a 24-core Xeon the previous version took 30 minutes; the
baseline, verdict and CAP experiments and the JSON format add roughly as
much again, so plan for about an hour (netem, when it runs, adds 20–30
minutes). Overnight is plenty.

**Measured links (netem).** It shapes the loopback interface with `tc` and
needs root, so it runs only after `sudo -v` (or as root); the run keeps the
sudo credentials fresh until then and always restores the interface. Without
sudo it is skipped and the figures use the analytic link model, labelled
"modelled". On a shared server, ask the administrator first: while netem runs,
every program on that machine that uses loopback (`localhost`) is slowed down.

**Without tmux or screen:**

```bash
nohup .venv/bin/python -m bench.run --preset final > final.out 2>&1 &
tail -f final.out
```

**On a SLURM cluster**, do not run on the login node. Submit a job instead:

```bash
cat > final.sbatch <<'EOF'
#!/bin/bash
#SBATCH --job-name=pq-sacp
#SBATCH --cpus-per-task=8
#SBATCH --time=04:00:00
#SBATCH --exclusive
cd ~/pq-sacp
.venv/bin/python -m bench.run --preset final --out results/final-slurm
EOF
sbatch final.sbatch
```

Remove `--exclusive` if your cluster does not allow it. The throughput
experiment uses only the CPUs the job was given.

## 7. If it stops

Each experiment is saved to `raw/<name>.json` as soon as it finishes. Continue
where it stopped, keeping everything already done:

```bash
cd ~/pq-sacp && source .venv/bin/activate
ls results/                                   # find the run directory
make resume RUN=results/final-<host>-<date>
```

To add or redo one experiment, for example measured links after `sudo -v`:

```bash
python -m bench.run --preset final --out results/final-<host>-<date> --resume --only netem
```

To redo an experiment that already finished, delete its `raw/<name>.json`
first. A failed experiment is logged with its traceback in
`raw/<name>.json`; the others still run.

## 8. Copy the results to your computer

Run this on your own computer, not on the server:

```bash
scp -r you@server:~/pq-sacp/results/final-<host>-<date> .
# or, resumable:
rsync -av you@server:~/pq-sacp/results/final-<host>-<date> .
```

Results are not pushed to GitHub (`results/` is in `.gitignore`).

## 9. Read and use the results

```
report/FINDINGS.md     a short answer to each research question, with numbers
report/REPORT.md       environment, experiment status, all figures and tables
report/figures/        fig1 … fig8 as PDF (for LaTeX) and PNG
report/tables/*.tex    booktabs tables; tables.md for reading
report/csv/            every measurement
```

In LaTeX: `\usepackage{booktabs}`, then `\input{tables/handshake.tex}` and
`\includegraphics{figures/fig4_record_batching.pdf}`. fig1, fig5 and fig7 are
one column wide; the others span two columns (`figure*`). Report the setup
from `environment.json`; `FINDINGS.md` ends with a ready-made setup sentence.

To restyle tables or figures without re-running:

```bash
make report RUN=results/final-<host>-<date>
make paper  RUN=results/final-<host>-<date>     # adds SVG figures
```

## 10. Updating the code later

```bash
cd ~/pq-sacp
git pull
source .venv/bin/activate
bash scripts/setup.sh              # only if requirements.txt changed
```

## Options

`python -m bench.run --help` lists everything.

| Option | Effect |
|---|---|
| `--preset smoke/quick/final` | size of the run (default `final`) |
| `--out DIR` | output directory (default `results/<preset>-<host>-<date>`) |
| `--resume` | keep finished experiments in DIR, run the rest |
| `--only a,b` / `--skip a,b` | choose experiments |
| `--suites C,PQ,...` / `--modes full,resume+KEM` | restrict suites or handshake forms |
| `--netem on/off/auto` | force or disable measured links |
| `--repeats N` | override the number of repetitions |

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Python 3.12 or newer is required` | `python3 -m pip install --user uv`, then `~/.local/bin/uv python install 3.12`, then `bash scripts/setup.sh` (step 3). On a cluster, `module load python/3.12` also works |
| `glibc ... is too old` | The server's Linux is older than RHEL 8 / Ubuntu 20.04. Use another machine, or run inside a container: `apptainer exec docker://python:3.12 bash scripts/setup.sh`, then prefix every command with `apptainer exec docker://python:3.12` |
| `Permission denied` on a script | run it with `bash`, as written here (`bash scripts/setup.sh`) |
| `No matching distribution found` during setup | the Python is too old or the glibc is (rows above) |
| `a C compiler (gcc or clang) is required` | `module load gcc` on a cluster, or ask the administrator for `build-essential` |
| Setup lists only 6 suites | liboqs failed to build or load: `bash scripts/build_liboqs.sh --force` and read its output |
| `ABORT: test suite failed` in `run.log` | `make test` shows which test |
| `warning: machine is busy` in `run.log` | other jobs are running; results will be noisier (stop with Ctrl-C and resume later) |
| `netem: will be skipped` | expected without sudo; see step 6 |
| `... already has results` | add `--resume`, or choose another `--out` |
| `localhost` is slow after an interrupted netem run | `sudo bash scripts/netem.sh clear` |
| `git clone` asks for a password | use a personal access token (step 2), or make the repository public |
