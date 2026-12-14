"""Pinned upstream packages for the optional desktop analyzers."""
import platform
import sys

from .macos_tools import ASSETS as MAC_ASSETS, Asset, MAC_NAMES


_PYPI = "https://files.pythonhosted.org/packages/"
_HADOLINT = "https://github.com/hadolint/hadolint/releases/download/v2.16.1/"
_OSV = "https://github.com/google/osv-scanner/releases/download/v2.7.1/"
_TRIVY = "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/"


def _binary(url, size, digest):
    return Asset(url, size, digest, binary_size=size, binary_sha256=digest)


WINDOWS = {
    "ruff": Asset(
        _PYPI + "bf/cf/b7bba7a55c40b09c01cff8fe0da5ba57a60b6033274f5c667ad29214d009/"
        "ruff-0.17.7-py3-none-win_amd64.whl",
        10_498_656, "ce9915aa189ff1155a9c63b3fd65127735e7b1c7029cea164fed28e26088df3a",
        "ruff-0.17.7.data/scripts/ruff.exe",
        27_393_328, "10a72f4f2d9aea997866bbfa6e1f64301a408caccd1e1b8692b6cecd14995660",
    ),
    "hadolint": _binary(
        _HADOLINT + "hadolint-windows-x86_64.exe",
        87_470_592, "5a6143afe4def7cab2d0f7deb1038171ee16095c2a020df648fdb75d541301da",
    ),
    "osv": _binary(
        _OSV + "osv-scanner_windows_amd64.exe",
        59_462_656, "7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800",
    ),
    "zizmor": Asset(
        _PYPI + "35/ee/24f1d8f12ea4df22658978dfbe3d6cdfb01b5420f17a56c1735130f6342f/"
        "zizmor-1.33.1-py3-none-win_amd64.whl",
        9_996_007, "1ebbb1111f5d98e6d0a3643afed1d808f880c7b7cbe671b0d08f37a26f0b7b0b",
        "zizmor-1.33.1.data/scripts/zizmor.exe",
        37_292_544, "05216eb5936cd97e336b058af82459abf7696114f931960a189a8a9b4afa500e",
    ),
    "trivy": Asset(
        _TRIVY + "trivy_0.77.0_windows-64bit.zip",
        54_285_569, "a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb",
        "trivy.exe",
        180_930_048, "74620b113b62939febd6c6665a211edec41ad9692d5685ec19c474eef3c161a6",
    ),
}

LINUX = {
    "ruff": Asset(
        _PYPI + "7f/91/9dba1e7cc912be9b9936688a48a49856bf3d5122a1f8120484c91eb8920a/"
        "ruff-0.17.7-py3-none-manylinux2014_x86_64.manylinux_2_17_x86_64.whl",
        10_725_178, "2efb76d650e55ea77211887e8ebfad1ba419e289fe17ec2db543bdc07553489f",
        "ruff-0.17.7.data/scripts/ruff",
        24_754_336, "c06846b33b1f86e0fcc07b03b175cb5c76e48b9e5476060ee5ce38bc4e570caf",
    ),
    "hadolint": _binary(
        _HADOLINT + "hadolint-linux-x86_64",
        56_665_608, "a61d39d96e6567f80066a978f37374116392ebae7024f1e09130eb1c96402244",
    ),
    "osv": _binary(
        _OSV + "osv-scanner_linux_amd64",
        58_187_936, "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8",
    ),
    "zizmor": Asset(
        _PYPI + "49/bf/89961bcb9034e7c25af39f6e9d65d37eff9314b49034c2e2bb70ae42d818/"
        "zizmor-1.33.1-py3-none-manylinux_2_28_x86_64.whl",
        10_623_554, "49eb92a95347e7da58c3123e4d5b297dbb6fe8ecc328e9db68df14c08e25e151",
        "zizmor-1.33.1.data/scripts/zizmor",
        39_923_256, "977455da20c6b1b5ba6af655c575f3b028a6f39cf984f8dc869fe2546ee7a7c9",
    ),
    "trivy": Asset(
        _TRIVY + "trivy_0.77.0_Linux-64bit.tar.gz",
        53_080_331, "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6",
        "trivy",
        177_332_384, "ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37",
    ),
}


def assets_for(system, arch):
    arch = arch.lower()
    if system == "darwin" and arch in {"arm64", "x86_64"}:
        return {key: MAC_ASSETS[arch, key] for key in MAC_NAMES}
    if arch in {"amd64", "x86_64"}:
        return {"win32": WINDOWS, "linux": LINUX}.get(system, {})
    return {}


def current_assets():
    return assets_for(sys.platform, platform.machine())


def analyzer_path(directory, key, system):
    name = MAC_NAMES[key] + (".exe" if system == "win32" else "")
    return directory / name if key in {"ruff", "hadolint"} else directory / key / name
