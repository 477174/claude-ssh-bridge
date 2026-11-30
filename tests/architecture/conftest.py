import pytest

from tests.architecture._scan import ROOT


@pytest.fixture
def src():
    return ROOT / "src"


@pytest.fixture
def seeded(tmp_path):
    """Writes {relpath: text} under tmp_path/src/csb/ and returns tmp_path/src."""
    def make(files: dict[str, str]):
        for rel, text in files.items():
            p = tmp_path / "src" / "csb" / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
        return tmp_path / "src"
    return make
