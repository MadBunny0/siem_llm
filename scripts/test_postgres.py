"""Run pytest in a new local, loopback-only PostgreSQL cluster.

Usage: python scripts/test_postgres.py [pytest arguments]
Optional SIEM_TEST_PG_BINDIR points to the local PostgreSQL bin directory.
"""

import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile


LOOPBACK = "127.0.0.1"
ADMIN = "siem_fixture_admin"
TOOL_NAMES = ("initdb", "pg_ctl", "psql", "createdb")


def _tools():
    bindir = os.environ.get("SIEM_TEST_PG_BINDIR")
    paths = {tool: shutil.which(tool, path=bindir) for tool in TOOL_NAMES}
    if missing := [tool for tool, path in paths.items() if not path]:
        raise RuntimeError(f"Install PostgreSQL server tools or set SIEM_TEST_PG_BINDIR: {', '.join(missing)}")
    return {tool: str(Path(path).resolve()) for tool, path in paths.items()}


def _local_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((LOOPBACK, 0))
        return listener.getsockname()[1]


def _write_private(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as output:
        output.write(value)


def _environment():
    # Ignore deployed URLs and inherited libpq settings. The child below gets
    # only credentials for the privately provisioned cluster.
    return {
        key: value for key, value in os.environ.items()
        if not key.startswith(("PG", "SIEM_TEST_POSTGRES"))
        and key not in {"DATABASE_URL", "SIEM_INGRESS_PG_DSN", "SIEM_E2E_TEST_DSN"}
    }


def _command(argv, env, *, script=None):
    try:
        subprocess.run(
            argv, env=env, input=script, text=True, check=True, timeout=30,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        # Some setup statements contain one-time passwords. Never echo their
        # input or server error context back to the terminal.
        raise RuntimeError(f"Disposable PostgreSQL setup failed at {Path(argv[0]).name}.") from exc


def _run(lab, tools, env, pytest_args):
    data = lab / "data"
    initial_password = lab / "initial-password"
    admin_passfile = lab / "pgpass-admin"
    owner_passfile = lab / "pgpass-owner"
    port = _local_port()
    name = f"siem_test_{secrets.token_hex(6)}"
    admin_password, owner_password, token = (secrets.token_hex(32) for _ in range(3))

    _write_private(initial_password, admin_password + "\n")
    _command([
        tools["initdb"], "-D", str(data), f"--username={ADMIN}",
        "--auth-local=reject", "--auth-host=scram-sha-256",
        f"--pwfile={initial_password}", "--encoding=UTF8", "--locale=C",
    ], env)
    initial_password.unlink()
    _write_private(admin_passfile, f"{LOOPBACK}:{port}:*:{ADMIN}:{admin_password}\n")
    _write_private(owner_passfile, f"{LOOPBACK}:{port}:{name}:{name}:{owner_password}\n")
    with (data / "postgresql.conf").open("a", encoding="ascii") as config:
        config.write(
            f"\nlisten_addresses = '{LOOPBACK}'\nport = {port}\n"
            "unix_socket_directories = ''\nmax_connections = 16\nshared_buffers = '16MB'\n"
        )

    _command([
        tools["pg_ctl"], "-D", str(data), "-l", str(lab / "postgres.log"),
        "-w", "-t", "10", "start",
    ], env)
    local_args = ["-h", LOOPBACK, "-p", str(port)]
    psql = [
        tools["psql"], "-X", "-w", "-q", "--set=ON_ERROR_STOP=1", *local_args,
    ]
    admin_env = env | {"PGPASSFILE": str(admin_passfile)}
    _command(
        [*psql, "-U", ADMIN, "-d", "postgres"], admin_env,
        script=f"CREATE ROLE {name} LOGIN PASSWORD '{owner_password}';\n",
    )
    _command([
        tools["createdb"], "-w", *local_args, "-U", ADMIN, "--owner", name, name,
    ], admin_env)
    owner_env = env | {"PGPASSFILE": str(owner_passfile)}
    _command(
        [*psql, "-U", name, "-d", name], owner_env,
        script="CREATE TABLE public.siem_test_fixture_attestation(token text PRIMARY KEY);\n"
        f"INSERT INTO public.siem_test_fixture_attestation VALUES ('{token}');\n",
    )
    return subprocess.call(
        [sys.executable, "-m", "pytest", *pytest_args],
        cwd=Path(__file__).resolve().parents[1],
        env=owner_env | {
            "SIEM_TEST_POSTGRES_DSN": f"postgresql+psycopg://{name}@{LOOPBACK}:{port}/{name}",
            "SIEM_TEST_POSTGRES_ATTESTATION": token,
        },
    )


def main(pytest_args):
    if os.name != "posix" or os.geteuid() == 0:
        print("Run the PostgreSQL test launcher as a non-root user on Linux, WSL or CI.", file=sys.stderr)
        return 2
    try:
        tools = _tools()
        lab = Path(tempfile.mkdtemp(prefix="siem-postgres-test-")).resolve()
    except (OSError, RuntimeError) as exc:
        print(exc, file=sys.stderr)
        return 2
    env = _environment()
    data = lab / "data"
    result = 2

    def terminate(_signal, _frame):
        raise SystemExit(143)

    previous = signal.signal(signal.SIGTERM, terminate)
    try:
        result = _run(lab, tools, env, pytest_args)
    except OSError:
        print("Could not provision disposable PostgreSQL; check permissions and local tools.", file=sys.stderr)
    except RuntimeError as exc:
        print(exc, file=sys.stderr)
    except KeyboardInterrupt:
        result = 130
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        try:
            if (data / "postmaster.pid").exists():
                _command([tools["pg_ctl"], "-D", str(data), "-m", "fast", "-w", "-t", "10", "stop"], env)
            # mkdtemp owns this exact path; never clean up a caller's database.
            shutil.rmtree(lab)
        except (OSError, RuntimeError):
            print(f"Could not stop/clean the private test cluster at {lab}.", file=sys.stderr)
            if result == 0:
                result = 2
        finally:
            signal.signal(signal.SIGTERM, previous)
    return result


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
