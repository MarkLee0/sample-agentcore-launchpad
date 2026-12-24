from launchpad_mcp.sync import plan_memberships, read_memberships

TENANTS = {
    "tenant-alpha": {"default_project": "t-alpha-main"},
    "tenant-beta": {"default_project": "t-beta-main"},
}


def test_adds_listed_users_with_an_account_only():
    accounts = {"sub-a": ("ua", set()), "sub-b": ("ub", {"t-alpha-main"})}
    desired = {
        ("sub-a", "tenant-alpha"),
        ("sub-a", "tenant-beta"),
        ("sub-b", "tenant-alpha"),
        ("sub-c", "tenant-alpha"),
    }
    adds, removes, owned = plan_memberships(desired, accounts, TENANTS, set())
    assert adds == {"t-alpha-main": ["ua"], "t-beta-main": ["ua"]}
    assert removes == []
    # ub was already a member (added manually): not adopted, so never removed later
    assert owned == {("ua", "t-alpha-main"), ("ua", "t-beta-main")}


def test_removes_only_what_the_sync_added():
    accounts = {
        "sub-a": ("ua", {"t-alpha-main", "t-beta-main"}),
        "sub-b": ("ub", {"t-alpha-main"}),
    }
    owned = {("ua", "t-alpha-main"), ("ua", "t-beta-main")}
    adds, removes, new = plan_memberships({("sub-a", "tenant-alpha")}, accounts, TENANTS, owned)
    assert adds == {} and removes == [("t-beta-main", "ua")]
    assert new == {("ua", "t-alpha-main")}  # ub (manual) untouched


def test_unknown_tenant_is_ignored_and_csv_parsed(tmp_path):
    f = tmp_path / "memberships.csv"
    f.write_text(
        "user_sub,tenant_id\nsub-a,tenant-unknown\n,tenant-alpha\nsub-b,tenant-alpha\n",
        "utf-8",
    )
    desired = read_memberships(f)
    assert desired == {("sub-a", "tenant-unknown"), ("sub-b", "tenant-alpha")}
    adds, _, _ = plan_memberships(desired, {"sub-a": ("ua", set())}, TENANTS, set())
    assert adds == {}
