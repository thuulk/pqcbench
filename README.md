# pqcbench

## Objective

Implement and validate **ECDH P-256** (classical) and **ML-KEM-768** (post-quantum) on a
Raspberry Pi 4. Characterize both with a repeatable benchmark methodology, compare execution time
and cryptographic object sizes, and document the classical vs. PQC trade-offs and the
platform-specific limitations.


## Requirements

The project runs on two kinds of platform, and each one needs different dependencies.

### Raspberry Pi 4 (Debian GNU/Linux 13 "trixie", aarch64)

Raspberry Pi OS is Debian with extra packages for the Pi's hardware, so everything below comes from
`apt`. The same programs also build on a Fedora laptop; the Fedora package names are given next to
each one.

- GNU C Compiler (`gcc`)
- OpenSSL 3 development headers (`libssl-dev` on Debian, `openssl-devel` on Fedora)
- cJSON development headers (`libcjson-dev` on Debian, `cjson-devel` on Fedora)
  ```
  sudo apt install gcc libssl-dev libcjson-dev              # Debian / Raspberry Pi OS
  sudo dnf install gcc openssl-devel cjson-devel            # Fedora
  ```
- Python 3 with `pandas`, `numpy` and `matplotlib` (only to analyze the results with `analysis.py`).
  Install them with the system's package manager, not `pip` (on Debian, `pip` refuses to install
  into the system Python with `externally-managed-environment`):
  ```
  sudo apt install python3-pandas python3-numpy python3-matplotlib   # Debian / Raspberry Pi OS
  sudo dnf install python3-pandas python3-numpy python3-matplotlib   # Fedora
  ```
- Go (only for the orchestrator; `go.mod` asks for 1.26.10). Debian 13's `golang` package is older
  than that, so on the Pi either install Go from [go.dev/dl](https://go.dev/dl/) or cross-compile
  the orchestrator on another machine and copy the binary over.

### ESP32 microcontroller (tested on an ESP32-WROOM-32U)

The firmware in `firmware/` is built and flashed from a computer (the host) connected to the board
by USB. Nothing is installed on the board itself.

- ESP-IDF v5.5.6, Espressif's development framework. Its installer brings the Xtensa cross-compiler,
  CMake, Ninja, `esptool` and its own Python environment. Follow
  [Espressif's Linux setup guide (RPM-based installation via dnf)](https://docs.espressif.com/projects/esp-idf/en/latest/esp32/get-started/linux-setup.html#rpm-based-linux-installation-via-dnf);
  it first asks for these host packages:
  ```
  sudo tee /etc/yum.repos.d/espressif-eim.repo << 'EOF'
  [eim]
  name=ESP-IDF Installation Manager
  baseurl=https://dl.espressif.com/dl/eim/rpm/$basearch
  enabled=1
  gpgcheck=0
  EOF

  sudo dnf install eim-cli

  eim install -i v5.5.6 -t esp32
  ```

  Activating the venv for esp32 operations
  ```
  source ~/.espressif/tools/activate_idf_v5.5.6.sh
  ```

  Mounting the esp32 dependencies into project directory
  ```
  cd ~/pqcbench
  idf.py create-project firmware            
  cd firmware
  idf.py set-target esp32                           
  idf.py add-dependency "wolfssl/wolfssl"            
  idf.py build
  ```

  Configuring the RAM memory that esp32 is to use
  ```
  idf.py menuconfig
  ```
  Then you search for Compponent Config -> ESP System Settings -> Main task stack size and set it to 32768 (32 KB). Finally you return to the main menu and dive into Serial flasher config -> Flash size (2 MB) and choose the 4 MB option.



- wolfSSL, which provides both ECDH P-256 and ML-KEM-768 on the ESP32. It is not installed with
  `apt` or `dnf`: it is an ESP-IDF component, declared in `firmware/main/idf_component.yml`, and
  ESP-IDF downloads and compiles it the first time you run `idf.py build` inside `firmware/`.
- A USB **data** cable (some cables only charge). The board's USB-to-serial chip (CP210x on the
  WROOM-32U boards) works with the driver already in the Linux kernel; the board shows up as
  `/dev/ttyUSB0`. Your user must be in the `dialout` group to open that port:
  ```
  sudo usermod -aG dialout $USER   # then log out and back in
  ```


## Running on the Raspberry Pi (Debian GNU/Linux)

Everything from here on is the Debian GNU/Linux pipeline: it runs on the Raspberry Pi (and on a
Fedora laptop for development), not on the ESP32. These programs use Linux features that a
microcontroller does not have, such as launching processes, reading `/proc` and `/sys`, and writing
files, so the ESP32 uses its own firmware in `firmware/` instead.

There are two ways to run the project on the Pi:
- **Efective Benchmark** compile and run each program yourself, in the order of the numbered sections.
- **Go Orchestrator (Developer Testing Tool):** let `orchestrator.go` compile and run all the programs for you with one command.

Every source file is compiled with the same flags:
```
gcc -fdiagnostics-color=always -g <path-to-file.c> -o <path-to-out-bin> -lssl -lcrypto -lcjson
```

All commands below are run from the repository root. `bin/` and `results/` are not tracked by git,
so create them first:
```
mkdir -p bin results/figs
```


## 1. Set up the benchmark files

Run these two programs once, before the first benchmark run. **Running either one again resets its
file and erases previous results.**

### Benchmark files (`benchmark.c`)
Creates `results/benchmark.csv` with its header row. Every measured operation is appended to this
file as one row. It also creates `results/runs.csv`, where the runner (`runner.c`) logs one row per
execution of `ecdh` or `mlkem` with the conditions of the system at that moment.
```
gcc -fdiagnostics-color=always -g src/benchmark.c -o bin/benchmark -lssl -lcrypto -lcjson
./bin/benchmark
```

### Repetition cache (`cache.c`)
Creates `results/cache.json`, which stores the next repetition number of each operation, plus the
run number used by the runner. This keeps the repetition count going across separate runs of the
benchmark instead of restarting at 1.
```
gcc -fdiagnostics-color=always -g src/cache.c -o bin/cache -lssl -lcrypto -lcjson
./bin/cache
```


## 2. Compile the ECDH P-256 benchmark (`ecdh.c`)

Generates a key pair for each party, derives the shared secret on both sides, checks that both
secrets match and serializes each private key as a raw 32-byte scalar. Before measuring, it runs
10 warm-up rounds of the same operations without logging them. Each key generation, derivation and
private-key serialization is then timed with `CLOCK_MONOTONIC` and appended to
`results/benchmark.csv`, with the time in nanoseconds (`time_ns`).
Each execution measures a single round. You don't run it yourself: the runner (`runner.c`) launches it.
```
gcc -fdiagnostics-color=always -g src/ecdh.c -o bin/ecdh -lssl -lcrypto -lcjson
```


## 3. Compile the ML-KEM-768 benchmark (`mlkem.c`)

Generates one ML-KEM-768 key pair, encapsulates a shared secret against its public key, decapsulates
the ciphertext with its private key, checks that both secrets match and serializes the private key
in its raw form. Before measuring, it runs 10 warm-up rounds of the same operations without logging
them. Key generation, encapsulation, decapsulation and private-key serialization are then timed with
`CLOCK_MONOTONIC` and appended to `results/benchmark.csv`, with the time in nanoseconds (`time_ns`).
Each execution measures a single round. You don't run it yourself: the runner (`runner.c`) launches it.
```
gcc -fdiagnostics-color=always -g src/mlkem.c -o bin/mlkem -lssl -lcrypto -lcjson
```


## 4. Run the benchmark with the runner (`runner.c`)

The runner repeats the benchmark 1000 times. In each iteration it launches `bin/ecdh` and then
`bin/mlkem` as child processes, measures how long each process takes, and reads the SoC
temperature, the CPU frequency (kHz) and the system load average. Each execution is appended to
`results/runs.csv`. `bin/ecdh` and `bin/mlkem` must be compiled before running it.
```
gcc -fdiagnostics-color=always -g src/runner.c -o bin/runner -lssl -lcrypto -lcjson
./bin/runner
```


## 5. Analyze the results (`analysis.py`)

Reads `results/benchmark.csv` and `results/runs.csv`, prints summary tables and saves the figures
in `results/figs/`.
```
python3 analysis.py
```


## Orchestrator (Developer Testing Tool)
The agent was designed as a tool that automates testing the repo pipeline on a developer enviroment;   
Directory Setup -> Source Code Compilation -> Final Binary Execution -> Data Generation -> Data Analysis

It runs the workflow for you with one command, it creates `results/`, `results/figs/` and `bin/`, compiles and runs `benchmark.c` and `cache.c`,  which generates the enviroment for the benchmark. The orchestrator also, compiles the binaries for `ecdh.c`, `mlkem.c` and `runner.c`, runs `bin/runner` and finally runs `analysis.py`. If any command fails, it prints the error and stops.
```
go run .
```
Or compile it once and run the binary:
```
go build -o bin/orchestrator .
./bin/orchestrator
```
It only compiles a program when its binary is missing. After changing a `.c` file, delete its binary
from `bin/` (or recompile it by hand) so the change is picked up.

On the Raspberry Pi, either install Go there, or cross-compile on the laptop and copy the binary:
```
GOOS=linux GOARCH=arm64 go build -o bin/orchestrator-arm64 .
scp bin/orchestrator-arm64 diegor@raspberrypi:~/pqcbench/bin/orchestrator
```


## Optional: check against the RFC 5903 test vector (`rfc_5903.c`)

Known-answer test that derives the shared secret from the fixed P-256 keys of
[RFC 5903 §8.1](https://www.rfc-editor.org/rfc/rfc5903.html#section-8.1) and compares it with the
expected value. Run it to confirm that the ECDH implementation matches the standard. It does not
write to the benchmark files.
```
gcc -fdiagnostics-color=always -g src/rfc_5903.c -o bin/rfc_5903 -lssl -lcrypto -lcjson
./bin/rfc_5903
```
