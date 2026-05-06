#!/usr/bin/env python3

import argparse
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OPENSSL_REPO = "https://github.com/openssl/openssl.git"
APT_PACKAGES = [
    "build-essential",
    "ca-certificates",
    "cmake",
    "git",
    "libsctp-dev",
    "lksctp-tools",
    "perl",
    "pkg-config",
    "python3",
]


def run(cmd, cwd=None, env=None, check=True):
    print("+", " ".join(str(x) for x in cmd))
    return subprocess.run(cmd, cwd=cwd, env=env, check=check, text=True)


def capture(cmd, cwd=None, env=None):
    print("+", " ".join(str(x) for x in cmd))
    return subprocess.run(cmd, cwd=cwd, env=env, check=True, text=True, capture_output=True)


def require_tool(name):
    if shutil.which(name) is None:
        raise SystemExit(f"missing required tool: {name}")


def run_with_optional_sudo(cmd, cwd=None, env=None, check=True):
    actual_cmd = list(cmd)
    if os.geteuid() != 0:
        if shutil.which("sudo") is None:
            raise SystemExit("installing system dependencies requires root or sudo")
        actual_cmd = ["sudo"] + actual_cmd
    return run(actual_cmd, cwd=cwd, env=env, check=check)


def capture_optional(cmd, cwd=None, env=None):
    print("+", " ".join(str(x) for x in cmd))
    return subprocess.run(cmd, cwd=cwd, env=env, check=False, text=True, capture_output=True)


def ensure_parent(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)


def install_system_deps(args):
    if shutil.which("apt-get") is None:
        raise SystemExit("automatic system dependency installation currently supports apt-get only")
    run_with_optional_sudo(["apt-get", "update"])
    run_with_optional_sudo(["apt-get", "install", "-y"] + APT_PACKAGES)


def ensure_sctp_runtime(args):
    result = capture_optional(["sysctl", "net.sctp.auth_enable"])
    if result.returncode != 0:
        raise SystemExit(
            "failed to inspect net.sctp.auth_enable; verify the kernel exposes SCTP sysctls"
        )

    line = result.stdout.strip()
    if line.endswith("= 1"):
        return

    raise SystemExit(
        "DTLS/SCTP requires net.sctp.auth_enable=1.\n"
        "Please run this command as root and retry:\n"
        "  sudo sysctl -w net.sctp.auth_enable=1"
    )


def fetch_openssl(args):
    require_tool("git")
    src_dir = Path(args.openssl_src).resolve()
    if src_dir.exists():
        print(f"skip fetch: {src_dir} already exists")
        return src_dir

    ensure_parent(src_dir)
    cmd = ["git", "clone"]
    if args.ref:
        cmd += ["--branch", args.ref]
    cmd += [args.openssl_repo, str(src_dir)]
    run(cmd, cwd=ROOT)
    return src_dir


def build_openssl(args):
    require_tool("make")
    src_dir = Path(args.openssl_src).resolve()
    install_dir = Path(args.install_dir).resolve()
    ssl_dir = install_dir / "ssl"
    install_dir.mkdir(parents=True, exist_ok=True)
    ssl_dir.mkdir(parents=True, exist_ok=True)

    if not src_dir.exists():
        raise SystemExit(f"OpenSSL source dir does not exist: {src_dir}")

    config_cmd = [
        str(src_dir / "config"),
        "enable-sctp",
        "shared",
        f"--prefix={install_dir}",
        f"--openssldir={install_dir / 'ssl'}",
        "--libdir=lib",
    ]
    run(config_cmd, cwd=src_dir)
    run(["make", f"-j{args.jobs}"], cwd=src_dir)
    run(["make", "install_sw"], cwd=src_dir)
    shutil.copy2(src_dir / "apps" / "openssl.cnf", ssl_dir / "openssl.cnf")
    return install_dir


def build_demo(args):
    require_tool("cmake")
    build_dir = Path(args.demo_build_dir).resolve()
    install_dir = Path(args.install_dir).resolve()
    include_dir = install_dir / "include"
    lib_dir = install_dir / "lib"
    cache_path = build_dir / "CMakeCache.txt"
    build_dir.mkdir(parents=True, exist_ok=True)

    if not (include_dir / "openssl" / "bio.h").exists():
        raise SystemExit(f"OpenSSL headers not found under {include_dir}; run build-openssl first")
    if not (lib_dir / "libssl.so").exists() and not (lib_dir / "libssl.a").exists():
        raise SystemExit(f"OpenSSL libraries not found under {lib_dir}; run build-openssl first")

    if cache_path.exists():
        cache_text = cache_path.read_text(encoding="utf-8", errors="ignore")
        stale_cache = (
            "/usr/include" in cache_text
            or "/usr/lib/x86_64-linux-gnu/libssl.so" in cache_text
            or "/usr/lib/x86_64-linux-gnu/libcrypto.so" in cache_text
        )
        if stale_cache:
            cache_path.unlink()

    run([
        "cmake",
        "-S",
        str(ROOT),
        "-B",
        str(build_dir),
        f"-DCMAKE_PREFIX_PATH={install_dir}",
        f"-DOPENSSL_ROOT_DIR={install_dir}",
        f"-DOPENSSL_INCLUDE_DIR={include_dir}",
        f"-DOPENSSL_SSL_LIBRARY={lib_dir / 'libssl.so'}",
        f"-DOPENSSL_CRYPTO_LIBRARY={lib_dir / 'libcrypto.so'}",
        f"-DOPENSSL_USE_STATIC_LIBS={'OFF' if args.openssl_shared else 'ON'}",
    ])
    run(["cmake", "--build", str(build_dir), "-j", str(args.jobs)])
    return build_dir


def openssl_env(args):
    env = demo_env(args)
    install_dir = Path(args.install_dir).resolve()
    bin_dir = install_dir / "bin"
    modules_dir = install_dir / "lib" / "ossl-modules"
    conf_path = install_dir / "ssl" / "openssl.cnf"
    existing_path = env.get("PATH", "")
    env["PATH"] = f"{bin_dir}:{existing_path}" if existing_path else str(bin_dir)
    if modules_dir.exists():
        env["OPENSSL_MODULES"] = str(modules_dir)
    if conf_path.exists():
        env["OPENSSL_CONF"] = str(conf_path)
    return env


def run_installed_openssl(args, openssl_args, check=True):
    install_dir = Path(args.install_dir).resolve()
    openssl_bin = install_dir / "bin" / "openssl"
    if not openssl_bin.exists():
        raise SystemExit(f"installed openssl binary not found: {openssl_bin}")
    return run([str(openssl_bin)] + list(openssl_args), env=openssl_env(args), check=check)


def generate_cert(args):
    install_dir = Path(args.install_dir).resolve()
    cert_dir = Path(args.cert_dir).resolve()
    cert_path = cert_dir / "server-cert.pem"
    key_path = cert_dir / "server-key.pem"

    if cert_path.exists() and key_path.exists():
        print(f"skip cert generation: {cert_path} and {key_path} already exist")
        return cert_path, key_path

    cert_dir.mkdir(parents=True, exist_ok=True)
    run_installed_openssl(args, [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "7",
        "-subj",
        "/CN=dtls-sctp-demo",
        "-keyout",
        str(key_path),
        "-out",
        str(cert_path),
    ])
    return cert_path, key_path


def demo_env(args):
    install_dir = Path(args.install_dir).resolve()
    env = os.environ.copy()
    lib_dir = install_dir / "lib64"
    if not lib_dir.exists():
        lib_dir = install_dir / "lib"
    existing = env.get("LD_LIBRARY_PATH", "")
    env["LD_LIBRARY_PATH"] = f"{lib_dir}:{existing}" if existing else str(lib_dir)
    return env


def start_server(args):
    build_dir = Path(args.demo_build_dir).resolve()
    cert_path, key_path = generate_cert(args)
    server_bin = build_dir / "dtls_sctp_server"
    log_path = Path(args.server_log).resolve()
    ensure_parent(log_path)
    env = demo_env(args)

    log_fp = open(log_path, "w", encoding="utf-8")
    proc = subprocess.Popen(
        [
            str(server_bin),
            "--host",
            args.server_host,
            "--port",
            str(args.port),
            "--cert",
            str(cert_path),
            "--key",
            str(key_path),
            "--verbose",
        ],
        cwd=ROOT,
        env=env,
        stdout=log_fp,
        stderr=subprocess.STDOUT,
        text=True,
    )

    time.sleep(args.server_start_wait)
    return proc, log_fp, cert_path


def stop_server(proc, log_fp):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
    log_fp.close()


def run_handshake_test(args):
    build_dir = Path(args.demo_build_dir).resolve()
    client_bin = build_dir / "dtls_sctp_client"
    env = demo_env(args)
    cert_path, _, _ = (Path(args.cert_dir).resolve() / "server-cert.pem", None, None)
    if not cert_path.exists():
        cert_path, _ = generate_cert(args)
    cmd = [
        str(client_bin),
        "handshake",
        "--host",
        args.client_host,
        "--port",
        str(args.port),
        "--connections",
        str(args.connections),
        "--ca",
        str(cert_path),
    ]
    if args.insecure:
        cmd.append("--insecure")
    result = capture(cmd, cwd=ROOT, env=env)
    print(result.stdout.strip())
    return result.stdout


def run_throughput_test(args):
    build_dir = Path(args.demo_build_dir).resolve()
    client_bin = build_dir / "dtls_sctp_client"
    env = demo_env(args)
    cert_path = Path(args.cert_dir).resolve() / "server-cert.pem"
    if not cert_path.exists():
        cert_path, _ = generate_cert(args)
    cmd = [
        str(client_bin),
        "throughput",
        "--host",
        args.client_host,
        "--port",
        str(args.port),
        "--packet-size",
        str(args.packet_size),
        "--duration",
        str(args.duration),
        "--ca",
        str(cert_path),
    ]
    if args.insecure:
        cmd.append("--insecure")
    result = capture(cmd, cwd=ROOT, env=env)
    print(result.stdout.strip())
    return result.stdout


def do_prepare(args):
    if not args.skip_system_deps:
        install_system_deps(args)
    fetch_openssl(args)
    build_openssl(args)
    build_demo(args)
    generate_cert(args)


def do_run_handshake(args):
    ensure_sctp_runtime(args)
    proc, log_fp, _ = start_server(args)
    try:
        run_handshake_test(args)
    finally:
        stop_server(proc, log_fp)


def do_run_throughput(args):
    ensure_sctp_runtime(args)
    proc, log_fp, _ = start_server(args)
    try:
        run_throughput_test(args)
    finally:
        stop_server(proc, log_fp)


def do_all(args):
    do_prepare(args)
    do_run_handshake(args)
    do_run_throughput(args)


def build_parser():
    parser = argparse.ArgumentParser(description="DTLS/SCTP OpenSSL performance demo helper")
    parser.set_defaults(func=None)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--openssl-repo", default=DEFAULT_OPENSSL_REPO)
    common.add_argument("--ref", default="openssl-3.0.13")
    common.add_argument("--openssl-src", default=str(ROOT / "deps" / "openssl"))
    common.add_argument("--openssl-build-dir", default=str(ROOT / "build" / "openssl"))
    common.add_argument("--install-dir", default=str(ROOT / "install" / "openssl"))
    common.add_argument("--demo-build-dir", default=str(ROOT / "build" / "demo"))
    common.add_argument("--cert-dir", default=str(ROOT / "install" / "certs"))
    common.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    common.add_argument("--openssl-shared", action="store_true", default=True)
    common.add_argument("--skip-system-deps", action="store_true")

    run_common = argparse.ArgumentParser(add_help=False, parents=[common])
    run_common.add_argument("--server-host", default="0.0.0.0")
    run_common.add_argument("--client-host", default="127.0.0.1")
    run_common.add_argument("--port", type=int, default=4444)
    run_common.add_argument("--server-log", default=str(ROOT / "logs" / "server.log"))
    run_common.add_argument("--server-start-wait", type=float, default=1.0)
    run_common.add_argument("--insecure", action="store_true")

    subparsers = parser.add_subparsers(dest="command")

    p_fetch = subparsers.add_parser("fetch-openssl", parents=[common])
    p_fetch.set_defaults(func=lambda a: fetch_openssl(a))

    p_deps = subparsers.add_parser("install-deps", parents=[common])
    p_deps.set_defaults(func=lambda a: install_system_deps(a))

    p_build_ossl = subparsers.add_parser("build-openssl", parents=[common])
    p_build_ossl.set_defaults(func=lambda a: build_openssl(a))

    p_build_demo = subparsers.add_parser("build-demo", parents=[common])
    p_build_demo.set_defaults(func=lambda a: build_demo(a))

    p_prepare = subparsers.add_parser("prepare", parents=[common])
    p_prepare.set_defaults(func=do_prepare)

    p_handshake = subparsers.add_parser("run-handshake", parents=[run_common])
    p_handshake.add_argument("--connections", type=int, default=1000)
    p_handshake.set_defaults(func=do_run_handshake)

    p_throughput = subparsers.add_parser("run-throughput", parents=[run_common])
    p_throughput.add_argument("--packet-size", type=int, default=1200)
    p_throughput.add_argument("--duration", type=int, default=10)
    p_throughput.set_defaults(func=do_run_throughput)

    p_all = subparsers.add_parser("all", parents=[run_common])
    p_all.add_argument("--connections", type=int, default=1000)
    p_all.add_argument("--packet-size", type=int, default=1200)
    p_all.add_argument("--duration", type=int, default=10)
    p_all.set_defaults(func=do_all)

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    if args.func is None:
        parser.print_help()
        return 1
    args.func(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
