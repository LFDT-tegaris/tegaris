"""Check the compact installation or expand its original sources offline."""

import argparse
import hashlib
import io
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
POSTGRES = ROOT / "migrations/postgres"
COMPACT = POSTGRES / "compact-v1"
ARCHIVE_HASH = "f616e9d30cb04e17212d48b93568acccf3aaa628837be573e5447eed2141ddb9"
MANIFEST_HASH = "0f0038e6f50545e191443542924a52c70b2e1baf6a1d433cb5b334708c8cb9c0"
ORIGINAL_LEDGER = "ad54fe93233453c81596a6160d019b546cb8cdff0f14e93e20395bb91259e953"
ORIGINAL_TREE = "f9dac2f5fcf8e5b91ad9d0599fafea6aecbb920daad6754b9bf6f6f23c359f46"


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fresh_inputs():
    listing = (COMPACT / "INSTALL.sha256").read_bytes()
    installer = (ROOT / "deploy/local/migrate.sh").read_text()
    require(f"manifest={digest(listing)}\n" in installer, "Unpinned installation inputs")
    result = {}
    for line in listing.decode().splitlines():
        sha, path = line.split("  ")
        data = (POSTGRES / path).read_bytes()
        require(digest(data) == sha, f"Fresh input changed: {path}")
        if path.startswith("compact-v1/facts/"):
            path = path.removeprefix("compact-v1/")
        require(path not in result, f"Duplicate input: {path}")
        result[path] = data
    with tarfile.open(fileobj=io.BytesIO(result.pop("compact-v1/inputs.tar.gz")), mode="r:gz") as files:
        for entry in files:
            path = entry.name
            require(entry.isfile() and path not in result and ".." not in Path(path).parts
                    and not Path(path).is_absolute(), f"Invalid input: {path}")
            result[path] = files.extractfile(entry).read()
    return result


def check_package(inputs):
    installer = (ROOT / "deploy/local/control-schema.sh").read_text()
    package = inputs["compact-v1/CHECKSUMS"]
    require(f"package_digest={digest(package)}\n" in installer, "Unpinned compact manifest")
    for line in package.decode().splitlines():
        sha, path = line.split("  ")
        if path.startswith("setup/"):
            data = (ROOT / "deploy/local" / path.removeprefix("setup/")).read_bytes()
        else:
            data = inputs[path.removeprefix("migrations/postgres/")]
        require(digest(data) == sha, f"Package digest mismatch: {path}")

    manifest = inputs["compact-v1/history.sha256"]
    require(digest(manifest) == MANIFEST_HASH, "Historical source list changed")
    expected = {path: sha for sha, path in (line.split("  ") for line in manifest.decode().splitlines())}
    for lane in ("control-api", "identity", "policy"):
        members = [path for path in inputs if path.startswith(lane + "/")]
        require(len(members) == 3 and f"{lane}/meta/_journal.json" in members
                and sum(path.endswith(".sql") for path in members) == 1
                and sum(path.endswith("_snapshot.json") for path in members) == 1,
                f"Unexpected migrations or snapshots in {lane}")
        for path in members:
            require(digest(inputs[path]) == expected.get("migrations/postgres/" + path),
                    f"Changed generation input: {path}")

    size = sum(p.stat().st_size for p in POSTGRES.parent.rglob("*") if p.is_file())
    require(size <= 25_000_000, "Migration source exceeds 25 MB")
    print(f"Verified compact package. Migration source size is {size:,} bytes.")
    return expected


def original_sources(expected, inputs):
    archive = COMPACT / "history.tar.xz"
    require(digest(archive.read_bytes()) == ARCHIVE_HASH, "Historical archive changed")
    with tarfile.open(archive, "r:xz") as files:
        for entry in files:
            path = entry.name
            require(entry.isfile() and path in expected, f"Unexpected archive member: {path}")
            data = files.extractfile(entry).read()
            require(digest(data) == expected.pop(path), f"Historical digest mismatch: {path}")
            yield path, data
    require(not expected, "Missing historical source files")

    yield "migrations/control/README.md", (POSTGRES.parent / "control/README.md").read_bytes()
    yield "migrations/postgres/facts/README.md", (POSTGRES / "facts/README.md").read_bytes()
    for path, data in inputs.items():
        if path == "common-primitives.sql" or path.startswith(("facts/", "candidate-index/")):
            yield "migrations/postgres/" + path, data


def verify(destination, fresh):
    inputs = fresh_inputs()
    expected = check_package(inputs)
    if destination:
        destination.mkdir(mode=0o700, exist_ok=False)
    inventory, receipts = [], []
    for path, data in original_sources(expected, inputs):
        sha = digest(data)
        if path.startswith("migrations/"):
            inventory.append(f"{sha}  {path}\n")
            if path.endswith(".sql") and path.split("/")[2] in ("identity", "policy", "control-api"):
                receipts.append(f"/{path}|{sha}\n")
        if destination:
            output = destination / path
            output.parent.mkdir(parents=True, exist_ok=True)
            with output.open("xb") as stream:
                stream.write(data)
    identity = digest("".join(sorted(receipts)).encode())
    require(len(receipts) == 559 and identity == ORIGINAL_LEDGER,
            "Control ledger and original migrations disagree")
    tree = "".join(sorted(inventory, key=lambda line: line[66:])).encode()
    require(digest(tree) == ORIGINAL_TREE, "Original migration tree mismatch")
    if fresh:
        fresh.mkdir(mode=0o700, exist_ok=False)
        for path, data in inputs.items():
            output = fresh / "migrations/postgres" / path
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_bytes(data)
    print(f"Verified {len(inventory)} original files, {len(receipts)} control receipts and installer sources.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--extract", type=Path, help="new directory for the historical inputs")
    target.add_argument("--fresh", type=Path, help="new directory for the exact fresh install inputs")
    args = parser.parse_args()
    verify(args.extract, args.fresh)
