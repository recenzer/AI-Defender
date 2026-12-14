"""Pinned upstream artifacts for native macOS project analyzers."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Asset:
    url: str
    size: int
    sha256: str
    member: str = ""
    binary_size: int | None = None
    binary_sha256: str | None = None


MAC_NAMES = {
    "ruff": "ruff",
    "hadolint": "hadolint",
    "osv": "osv-scanner",
    "zizmor": "zizmor",
    "trivy": "trivy",
}


def _binary(url: str, size: int, digest: str) -> Asset:
    return Asset(url, size, digest, binary_size=size, binary_sha256=digest)


_PYPI = "https://files.pythonhosted.org/packages/"
_HADOLINT = "https://github.com/hadolint/hadolint/releases/download/v2.16.1/"
_OSV = "https://github.com/google/osv-scanner/releases/download/v2.7.1/"
_TRIVY = "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/"

# Archive pins come from PyPI and GitHub; wheel member pins come from RECORD.
ASSETS = {
    ("arm64", "ruff"): Asset(
        _PYPI + "95/ba/472b7559ae031eef324085e211213ebdefc908ee7ef59e3ce6dd203b9bd5/"
        "ruff-0.17.7-py3-none-macosx_11_0_arm64.whl",
        9_605_370,
        "3a1bbc782cf763ebb988372c60d63ec789b57909acbe755e68d1c1a797f0c90e",
        "ruff-0.17.7.data/scripts/ruff",
        22_312_256,
        "46895cb6588da152c51a569480dcb7d8aefbfef5aed42b16b999eb14391c5615",
    ),
    ("x86_64", "ruff"): Asset(
        _PYPI + "d1/2c/50c97f17c6cfb1e372cfd34fdce6638348e95979f1b7f90a2df93c30c300/"
        "ruff-0.17.7-py3-none-macosx_10_12_x86_64.whl",
        10_320_888,
        "e0c44e4a0c62d8e14a33bae9858f95877c84eacc88caee8bc9e03a1bec3eb238",
        "ruff-0.17.7.data/scripts/ruff",
        23_737_888,
        "b0082aee30c18bb6e0e2c3006d800f176d8ba1ee35cb8da546fb03860e5eb066",
    ),
    ("arm64", "hadolint"): _binary(
        _HADOLINT + "hadolint-macos-arm64",
        105_025_288,
        "9c04539bd0eb6306b07bb42431013ddc2099f3d3e2363449df11709008d61712",
    ),
    ("x86_64", "hadolint"): _binary(
        _HADOLINT + "hadolint-macos-x86_64",
        23_960_336,
        "a92fe0bfefe1d4aa5082c54ad051f1e9c8b5b21f0a9cfa475867ee1cd5882672",
    ),
    ("arm64", "osv"): _binary(
        _OSV + "osv-scanner_darwin_arm64",
        55_745_714,
        "b22c02877a811c8f78956e8643efa554932b7378f590d13f8e97d4e9448a29f3",
    ),
    ("x86_64", "osv"): _binary(
        _OSV + "osv-scanner_darwin_amd64",
        59_352_784,
        "b8420d5485ba792626315f1bf9a5a2046e971d38eea75bf9090c38852dbc3b1b",
    ),
    ("arm64", "zizmor"): Asset(
        _PYPI + "e1/fa/6e0fe9169c5675614767b120a0d34f42c30f7858beb3b2121d9fd798275d/"
        "zizmor-1.33.1-py3-none-macosx_11_0_arm64.whl",
        9_933_389,
        "eaaeb5c4c4947fe4a29d69e90f45cd31bd68a7cb99f3171e4d32199761cb8aba",
        "zizmor-1.33.1.data/scripts/zizmor",
        35_991_344,
        "baa3d87c1babca95868a86ea0641019b94f88cff729d43858a80c77ffde4afc5",
    ),
    ("x86_64", "zizmor"): Asset(
        _PYPI + "0d/54/697841064465eefacbbb425a364dc008a4e4ac4d96ced7b704d4a2932d06/"
        "zizmor-1.33.1-py3-none-macosx_10_12_x86_64.whl",
        10_312_498,
        "f4458e4d845075a2238aee01874d1fbab4e4ba3983d844415dcb4f7bcd61ee08",
        "zizmor-1.33.1.data/scripts/zizmor",
        38_125_352,
        "c9ea17b22b417a4cdabcde6bb2aaf0ff2a8f57214ebf050174aa81f2591b3eb4",
    ),
    ("arm64", "trivy"): Asset(
        _TRIVY + "trivy_0.77.0_macOS-ARM64.tar.gz",
        50_112_717,
        "83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5",
        "trivy",
    ),
    ("x86_64", "trivy"): Asset(
        _TRIVY + "trivy_0.77.0_macOS-64bit.tar.gz",
        54_173_535,
        "80418b41b3371b2013a28d438f6051e0d430ba6619a71efb4bcb423b367fdfd7",
        "trivy",
    ),
}
