import pytest

from launchpad_mcp import tenants


def test_csv_import(tmp_path):
    src = tmp_path / "tenants.csv"
    src.write_text(
        "tenant_id,tenant_name,department_id,default_project\n"
        "tenant-alpha,Alpha Corp,dept-alpha,alpha-main\n"
        "tenant-beta,Beta Inc,dept-beta,\n",
        "utf-8",
    )
    out = tenants.load(src)
    assert out["tenant-alpha"] == {
        "name": "Alpha Corp",
        "department_id": "dept-alpha",
        "workspace": "default",
        "default_project": "alpha-main",
    }
    assert "default_project" not in out["tenant-beta"]


@pytest.mark.parametrize(
    "body",
    [
        "tenant_id,department_id\nt1,a\nt1,b\n",
        "tenant_id,department_id\n../x,a\n",
        "tenant_id,department_id\n..,a\n",
        "tenant_id,department_id,default_project\nt1,a,..\n",
    ],
)
def test_bad_rows_are_refused(tmp_path, body):
    src = tmp_path / "tenants.csv"
    src.write_text(body, "utf-8")
    with pytest.raises(ValueError):
        tenants.load(src)
