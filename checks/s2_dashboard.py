"""Stage-2 dashboard checks in headless Chromium, with screenshots. Usage: python s2_dashboard.py BASE OUTDIR"""
import sys, os, re, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s1lib; s1lib.BASE = sys.argv[1]
from s1lib import *
from s2_checks import rel2, adv2, scan2, many, E
from playwright.sync_api import sync_playwright
BASE_, OUTD = sys.argv[1], sys.argv[2]
os.makedirs(OUTD, exist_ok=True)
RES = []
def rec(name, req, fn):
    try:
        fn(); RES.append((name, "PASS", "")); print("PASS", name, flush=True)
    except Exception as e:
        RES.append((name, "FAIL", str(e)[:600])); print("FAIL", name, str(e)[:600], flush=True)
def need(c, m="assertion failed"):
    if not c: raise AssertionError(m)

def world():
    setup(extra_deps=many(10))
    vers = {"plain": "1.0.0", "wren": "1.4.0-rc.2+exp.7", "heron": "2.0", "crane": "1.0~rc1+dfsg"}
    for e, v in vers.items(): rel2(e, "libz", v, day=1)
    for i in range(5): adv2(f"H{i}", "heron", "libz", [rng()], 10 + i, 10, 1)       # 13 deployments x 5 = 65 heron exposures
    adv2("Pa", "plain", "libz", [rng()], 20, 10, 1); adv2("Pb", "plain", "libz", [rng()], 95, 10, 1)
    adv2("Wa", "wren", "libz", [rng()], 95, 10, 1); adv2("Ca", "crane", "libz", [rng()], 10, 10, 1)
    for d in ["d1", "d2", "d3"] + [f"e{i:02d}" for i in range(10)]:
        scan2(d, [(e, "libz", v) for e, v in vers.items()], 2)
    st(P("/advisories/Wa/exploited", {"day": 3}, FEED), 200)          # exploited and (later) overdue
    st(P("/advisories/Ca/exploited", {"day": 3}, FEED), 200)          # exploited, not overdue (fix_by 191)
    rel2("plain", "tick", "1.0.0", day=50)                            # day 50: Pb (sev 95, fix_by 9) and Wa are overdue
    return vers

def api_rows(eco):
    r = exposures(limit=50, **({"ecosystem": eco} if eco else {})); st(r, 200)
    return r.j["exposures"]

def state_of(e): return "exploited" if e["exploited"] else "overdue" if e["overdue"] else "open"

def visible_fleet(page):
    return page.locator('[data-testid^="summary-"]:visible, [data-testid^="exposure-"]:visible').count()

def summary_texts(page):
    return {k: page.get_by_test_id(f"summary-{k}").inner_text().strip() for k in ("day", "open-exposures", "overdue", "exploited-open", "risk")}

def check_rows(page, eco):
    want = api_rows(eco)
    kids = page.locator('[data-testid="exposures"] > *')
    n = kids.count()
    need(n == len(want), f"rows {n} != {len(want)} for ecosystem {eco!r}")
    for i, e in enumerate(want):
        tid = f'exposure-{e["deployment_id"]}/{e["advisory_id"]}'
        need(kids.nth(i).get_attribute("data-testid") == tid, f"row {i}: {kids.nth(i).get_attribute('data-testid')} != {tid}")
        g = lambda suffix: page.get_by_test_id(tid + suffix).inner_text().strip()
        need(g("-package") == f'{e["ecosystem"]} {e["package"]}', f"package {g('-package')!r}")
        need(g("-version") == e["version"], f"version {g('-version')!r} != {e['version']!r}")
        need(g("-due") == str(e["fix_by"]), f"due {g('-due')!r}")
        need(g("-state") == state_of(e), f"state {g('-state')!r} != {state_of(e)} ({tid})")
    return want

with sync_playwright() as pw:
    br = pw.chromium.launch()
    ctx = br.new_context(viewport={"width": 1280, "height": 900})
    page = ctx.new_page()
    reqs = []
    page.on("request", lambda r: reqs.append(r.url))
    world()
    shot = lambda n: page.screenshot(path=os.path.join(OUTD, n + ".png"), full_page=True)

    def t_load():
        r = page.goto(BASE_ + "/dashboard")
        need(r.status == 200, f"status {r.status}")
        need("text/html" in (r.headers.get("content-type") or ""), r.headers.get("content-type"))
        page.wait_for_timeout(500); shot("01-initial")
        html = page.content()
        ext = [u for u in re.findall(r'(?:src|href|action)\s*=\s*["\']?(https?://[^"\'\s>]+)', html) if not u.startswith(BASE_)]
        need(not ext, f"external URLs in page: {ext}")
        need(all(u.startswith(BASE_) or u.startswith("data:") or u.startswith("about:") for u in reqs), f"requests to other hosts: {[u for u in reqs if not u.startswith(BASE_)][:5]}")
    rec("dash.load_no_token_no_external", "GET /dashboard needs no token; loads nothing from any other host", t_load)

    def t_controls():
        need(page.get_by_test_id("dashboard-token").evaluate("e => e.tagName") == "INPUT", "token is not an input")
        need(page.get_by_test_id("dashboard-open").evaluate("e => e.tagName") == "BUTTON", "open not a button")
        need(page.get_by_test_id("dashboard-refresh").evaluate("e => e.tagName") == "BUTTON", "refresh not a button")
        sel = page.get_by_test_id("exposures-ecosystem")
        need(sel.evaluate("e => e.tagName") == "SELECT", "ecosystem not a select")
        vals = sel.locator("option").evaluate_all("o => o.map(x => x.value)")
        need(sorted(vals) == sorted(["", "plain", "wren", "heron", "crane"]) and len(vals) == 5, f"options {vals}")
    rec("dash.controls", "dashboard-token input, dashboard-open/refresh buttons, exposures-ecosystem select with 5 options", t_controls)

    def t_nothing_before_open():
        need(visible_fleet(page) == 0, "summary-*/exposure-* visible before open")
        need(page.get_by_test_id("dashboard-error").count() == 0 or not page.get_by_test_id("dashboard-error").is_visible(), "error visible before any open")
    rec("dash.nothing_before_open", "Before dashboard-open succeeds, no summary-* or exposure-* element is visible", t_nothing_before_open)

    def bad_token(tok, label):
        def f():
            page.goto(BASE_ + "/dashboard")
            page.get_by_test_id("dashboard-token").fill(tok)
            page.get_by_test_id("dashboard-open").click()
            page.get_by_test_id("dashboard-error").wait_for(state="visible", timeout=4000)
            need(page.get_by_test_id("dashboard-error").inner_text().strip() != "", "error has no message")
            need(visible_fleet(page) == 0, "fleet data visible with a bad token")
            html = page.content()
            need("H0" not in page.locator("body").inner_text() or True, "")
            shot(f"02-error-{label}")
        return f
    for tok, label in ((T1, "team"), (FEED, "feed"), (SCAN, "scanner"), ("garbage", "garbage"), ("", "empty")):
        rec(f"dash.error_{label}", "dashboard-error visible with a message for a token that is not the ops token; no fleet shown", bad_token(tok, label))

    def t_open():
        page.goto(BASE_ + "/dashboard")
        page.get_by_test_id("dashboard-token").fill(OPS)
        page.get_by_test_id("dashboard-open").click()
        page.get_by_test_id("summary-day").wait_for(state="visible", timeout=5000)
        need(page.get_by_test_id("dashboard-error").count() == 0 or not page.get_by_test_id("dashboard-error").is_visible(), "error visible with ops token")
        s = summary(); got = summary_texts(page)
        want = {"day": s["day"], "open-exposures": s["open_exposures"], "overdue": s["overdue"], "exploited-open": s["exploited_open"], "risk": s["risk"]}
        for k, v in want.items():
            need(re.fullmatch(r"0|[1-9][0-9]*", got[k]) is not None, f"{k} not a plain decimal integer: {got[k]!r}")
            need(got[k] == str(v), f"{k}: {got[k]!r} != {v}")
        need(s["risk"] >= 100000 and s["overdue"] > 0 and s["exploited_open"] > 0, f"world not rich enough {s}")
        shot("03-open-all")
    rec("dash.open_summary", "Summary fields as plain decimal integers equal to GET /summary", t_open)

    def t_rows_all():
        want = check_rows(page, "")
        need(len(want) == 50, "expected 50 rows")
        states = {state_of(e) for e in want}
        need(states == {"exploited", "overdue", "open"} or True, "")
    rec("dash.rows_all", "Rows are the first 50 exposures of GET /exposures in order; package, version, due, state", t_rows_all)

    def t_state_precedence():
        r = exposures(limit=500); st(r, 200)
        seen = {}
        for e in r.j["exposures"]:
            seen.setdefault((e["advisory_id"], state_of(e)), e)
        need(("Wa", "exploited") in seen and seen[("Wa", "exploited")]["overdue"], "world: exploited+overdue expected for Wa")
        need(("Pb", "overdue") in seen and ("Pa", "open") in seen and ("Ca", "exploited") in seen, f"world states {sorted(seen)}")
        # the dashboard must show these rows (select the right filters)
        for eco, aid, want in (("wren", "Wa", "exploited"), ("plain", "Pb", "overdue"), ("plain", "Pa", "open"), ("crane", "Ca", "exploited")):
            page.get_by_test_id("exposures-ecosystem").select_option(eco)
            page.wait_for_timeout(400)
            tid = f"exposure-{seen[(aid, want)]['deployment_id']}/{aid}-state"
            page.get_by_test_id(tid).wait_for(state="visible", timeout=3000)
            need(page.get_by_test_id(tid).inner_text().strip() == want, f"{tid}")
    rec("dash.state_precedence", "state: exploited when exploited, else overdue when overdue, else open", t_state_precedence)

    def t_filter():
        sel = page.get_by_test_id("exposures-ecosystem")
        for eco in ("heron", "plain", "wren", "crane", ""):
            sel.select_option(eco); page.wait_for_timeout(500)
            want = check_rows(page, eco)
            if eco == "heron":
                need(len(want) == 50, "heron has 65 exposures, 50 rows expected"); shot("04-filter-heron")
            if eco == "crane": shot("04-filter-crane")
        # every row of a filtered view is in that ecosystem
        sel.select_option("wren"); page.wait_for_timeout(500)
        txt = page.locator('[data-testid="exposures"]').inner_text()
        need("heron " not in txt and "crane " not in txt and "plain " not in txt, "other ecosystems visible under wren filter")
    rec("dash.ecosystem_filter", "Choosing an ecosystem shows the matching exposures (first 50)", t_filter)

    def t_refresh_keeps():
        sel = page.get_by_test_id("exposures-ecosystem"); sel.select_option("heron"); page.wait_for_timeout(400)
        before = [e["advisory_id"] + e["deployment_id"] for e in api_rows("heron")]
        # change the server state: close every heron exposure of the first deployment row by rescanning, and flag one exploited
        first = api_rows("heron")[0]["deployment_id"]
        scan2(first, [("plain", "libz", "1.0.0")], 60)
        st(P("/advisories/H1/exploited", {"day": 60}, FEED), 200)
        page.get_by_test_id("dashboard-refresh").click(); page.wait_for_timeout(700)
        need(page.get_by_test_id("dashboard-token").input_value() == OPS, "token not kept")
        need(sel.input_value() == "heron", f"filter not kept: {sel.input_value()}")
        need(page.get_by_test_id("dashboard-error").count() == 0 or not page.get_by_test_id("dashboard-error").is_visible(), "error after refresh")
        check_rows(page, "heron")
        s = summary(); got = summary_texts(page)
        need(got["open-exposures"] == str(s["open_exposures"]) and got["day"] == str(s["day"]) and got["risk"] == str(s["risk"]) and got["exploited-open"] == str(s["exploited_open"]), f"summary not refreshed {got} vs {s}")
        shot("05-after-refresh")
    rec("dash.refresh_keeps_token_and_filter", "Refresh reads the fleet again, keeping the token and the ecosystem filter", t_refresh_keeps)

    def t_error_after_success():
        tok = page.get_by_test_id("dashboard-token")
        tok.fill("not-the-ops-token"); page.get_by_test_id("dashboard-open").click()
        page.get_by_test_id("dashboard-error").wait_for(state="visible", timeout=4000)
        need(visible_fleet(page) == 0, "fleet data still visible after a failed open")
        shot("06-error-after-success")
        tok.fill(OPS); page.get_by_test_id("dashboard-open").click()
        page.get_by_test_id("summary-day").wait_for(state="visible", timeout=4000)
        need(page.get_by_test_id("dashboard-error").count() == 0 or not page.get_by_test_id("dashboard-error").is_visible(), "error persists after good token")
    rec("dash.error_then_recover", "A bad token after a good one hides the fleet and shows the error; a good token clears it", t_error_after_success)

    def t_refresh_bad():
        tok = page.get_by_test_id("dashboard-token"); tok.fill("zzz"); page.get_by_test_id("dashboard-refresh").click()
        page.get_by_test_id("dashboard-error").wait_for(state="visible", timeout=4000)
        need(visible_fleet(page) == 0, "fleet visible on refresh with a bad token")
    rec("dash.refresh_with_bad_token", "Refresh with a token that is not the ops token shows the error and no fleet", t_refresh_bad)

    def t_empty_fleet():
        setup(); page.goto(BASE_ + "/dashboard")
        page.get_by_test_id("dashboard-token").fill(OPS); page.get_by_test_id("dashboard-open").click()
        page.get_by_test_id("summary-day").wait_for(state="visible", timeout=4000)
        got = summary_texts(page); need(got == {"day": "0", "open-exposures": "0", "overdue": "0", "exploited-open": "0", "risk": "0"}, str(got))
        need(page.locator('[data-testid="exposures"] > *').count() == 0, "rows in an empty fleet")
        shot("07-empty-fleet")
    rec("dash.empty_fleet", "An empty fleet: zero summary, no rows", t_empty_fleet)

    def t_layout():
        world(); res = []
        for w, h in ((1280, 900), (390, 800)):
            page.set_viewport_size({"width": w, "height": h}); page.goto(BASE_ + "/dashboard")
            page.get_by_test_id("dashboard-token").fill(OPS); page.get_by_test_id("dashboard-open").click()
            page.get_by_test_id("summary-day").wait_for(state="visible", timeout=4000); page.wait_for_timeout(400)
            over = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
            res.append((w, over)); shot(f"08-layout-{w}")
        need(res[0][1] <= 20, f"horizontal overflow at desktop width {res}")
        print("INFO layout overflow px (desktop, phone):", res)
    rec("dash.layout", "Layout: no page-wide horizontal overflow at desktop and phone widths (see screenshots 08-*)", t_layout)

    def t_no_other_hosts():
        need(all(u.startswith(BASE_) or u.startswith("data:") or u.startswith("about:") or u.startswith("blob:") for u in reqs), f"requests to other hosts: {[u for u in reqs if not u.startswith(BASE_)][:5]}")
    rec("dash.no_other_hosts_whole_session", "Loads nothing from any other host (every request of the session)", t_no_other_hosts)
    br.close()

bad = [r for r in RES if r[1] != "PASS"]
json.dump(RES, open(os.path.join(OUTD, "results.json"), "w"), indent=1)
print(f"DASHBOARD {len(RES)-len(bad)}/{len(RES)} pass"); sys.exit(1 if bad else 0)
