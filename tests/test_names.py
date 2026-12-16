"""names.read_names: schema and `source` validation (synthetic)."""
import pytest

from tpfidb.names import SOURCES, NameRow, read_names


def test_every_known_source_reads(tmp_path):
    p = tmp_path / "n.csv"
    p.write_text("address,name,unit,source\n"
                 + "".join(f"1000:{i:04x},N{i},U,{s}\n" for i, s in enumerate(sorted(SOURCES))))
    assert [r.source for r in read_names(p)] == sorted(SOURCES)
    assert read_names(p)[0] == NameRow("1000:0000", "N0", "U", sorted(SOURCES)[0])


@pytest.mark.parametrize("bad", ["tier", "Exact", "", "same_slot"])
def test_unknown_source_is_rejected(tmp_path, bad):
    p = tmp_path / "n.csv"
    p.write_text(f"address,name,unit,source\n1000:0000,X,U,{bad}\n")
    with pytest.raises(ValueError, match="n.csv:2: source"):
        read_names(p)


def test_wrong_field_count_is_rejected(tmp_path):
    p = tmp_path / "n.csv"
    p.write_text("address,name,unit,source\n1000:0000,X,U\n")
    with pytest.raises(ValueError, match="4 fields"):
        read_names(p)


def test_tpmap_alias_is_refused_in_a_library_names_file(tmp_path):
    """`tpmap-alias` belongs to held-out truth only: a library NAMES file holding one is
    refused, and only a truth read accepts it."""
    from tpfidb.names import TRUTH_SOURCES
    assert "tpmap-alias" in TRUTH_SOURCES and "tpmap-alias" not in SOURCES
    p = tmp_path / "NAMES.csv"
    p.write_text("address,name,unit,source\n1065:00d0,HiResColor,Graph3,tpmap-alias\n")
    with pytest.raises(ValueError, match="NAMES.csv:2: source 'tpmap-alias'"):
        read_names(p)
    assert read_names(p, truth=True) == [
        NameRow("1065:00d0", "HiResColor", "Graph3", "tpmap-alias")]
