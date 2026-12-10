from types import SimpleNamespace

from extension_shield.api.database import SupabaseDatabase, _escape_postgrest_like_term


class _FakeQuery:
    def __init__(self, response_data=None, execute_error=None):
        self.response_data = response_data or []
        self.execute_error = execute_error
        self.or_calls = []

    def select(self, *_args, **_kwargs):
        return self

    def eq(self, *_args, **_kwargs):
        return self

    def or_(self, filter_expr):
        self.or_calls.append(filter_expr)
        return self

    def order(self, *_args, **_kwargs):
        return self

    def limit(self, *_args, **_kwargs):
        return self

    def in_(self, *_args, **_kwargs):
        return self

    def execute(self):
        if self.execute_error is not None:
            raise self.execute_error
        return SimpleNamespace(data=self.response_data)


class _FakeClient:
    def __init__(self, queries):
        self._queries = list(queries)

    def table(self, _table_name):
        return self._queries.pop(0)


def _make_supabase_db(*queries):
    db = SupabaseDatabase.__new__(SupabaseDatabase)
    db.client = _FakeClient(queries)
    db.table_scan_results = "scan_results"
    return db


def test_escape_postgrest_like_term_escapes_wildcards_and_backslashes():
    assert _escape_postgrest_like_term(r"100%_match\value") == r"100\%\_match\\value"


def test_get_recent_scans_escapes_search_term_in_supabase_or_filter():
    query = _FakeQuery(
        response_data=[
            {
                "extension_id": "abcdefghijklmnopabcdefghijklmnop",
                "extension_name": "Safe Search",
                "updated_at": "2026-04-02T00:00:00+00:00",
            }
        ]
    )
    db = _make_supabase_db(query, _FakeQuery())

    db.get_recent_scans(limit=5, search=r"100%_match\value")

    assert query.or_calls[-1] == (
        r"extension_name.ilike.%100\%\_match\\value%,"
        r"extension_id.ilike.%100\%\_match\\value%"
    )


def test_get_recent_scans_fallback_escapes_search_term_in_supabase_or_filter():
    primary_query = _FakeQuery(execute_error=Exception("column visibility does not exist"))
    fallback_query = _FakeQuery(
        response_data=[
            {
                "extension_id": "abcdefghijklmnopabcdefghijklmnop",
                "extension_name": "Fallback Search",
                "updated_at": "2026-04-02T00:00:00+00:00",
            }
        ]
    )
    db = _make_supabase_db(primary_query, fallback_query, _FakeQuery())

    db.get_recent_scans(limit=5, search=r"100%_match\value")

    assert fallback_query.or_calls[-1] == (
        r"extension_name.ilike.%100\%\_match\\value%,"
        r"extension_id.ilike.%100\%\_match\\value%"
    )


class _RecordingQuery(_FakeQuery):
    def __init__(self, response_data=None, execute_error=None):
        super().__init__(response_data, execute_error)
        self.selected = None
        self.in_calls = []

    def select(self, cols, *_args, **_kwargs):
        self.selected = cols
        return self

    def in_(self, column, values):
        self.in_calls.append((column, list(values)))
        return self


def _row(ext_id, name, **extra):
    return {"extension_id": ext_id, "extension_name": name,
            "scanned_at": "2026-04-02T00:00:00+00:00", **extra}


def test_search_reads_full_rows_only_for_top_results():
    ids = [c * 32 for c in "abcdefgh"]
    candidates = _RecordingQuery([_row(i, f"Tab helper {n}") for n, i in enumerate(ids)])
    # Exact title match ranks first even though it was scanned least recently.
    candidates.response_data.append(_row("z" * 32, "Tab"))
    full = _RecordingQuery(
        [_row(i, "x", summary={"k": 1}) for i in ["a" * 32, "z" * 32, "b" * 32]]
    )
    db = _make_supabase_db(candidates, full)

    rows = db.get_recent_scans(limit=3, search="Tab")

    assert "summary" not in candidates.selected
    assert "summary" in full.selected
    assert full.in_calls == [("extension_id", ["z" * 32, "a" * 32, "b" * 32])]
    assert [r["extension_id"] for r in rows] == ["z" * 32, "a" * 32, "b" * 32]


def test_search_with_no_candidates_reads_nothing_more():
    db = _make_supabase_db(_RecordingQuery([]))

    assert db.get_recent_scans(limit=3, search="nothing") == []


def test_list_without_search_is_one_full_query():
    query = _RecordingQuery([_row("a" * 32, "A", summary={})])
    db = _make_supabase_db(query)

    rows = db.get_recent_scans(limit=10)

    assert "summary" in query.selected and query.in_calls == []
    assert [r["extension_id"] for r in rows] == ["a" * 32]
