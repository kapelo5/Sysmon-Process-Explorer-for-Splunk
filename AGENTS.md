# Notes for coding agents

Read this before you change the app or adapt it to someone's Splunk. The user-facing overview is [README.md](README.md).

## Layout

| Path | What |
|---|---|
| `sysmon_process_explorer/` | The Splunk app. Install it by copying it to `$SPLUNK_HOME/etc/apps/`. |
| `.../default/data/ui/views/process_list.xml` | Home dashboard. Tabs = a `link` input whose `<change>` sets one `tab_*` token and unsets the others; rows and searches use `depends=` so only the open tab runs. |
| `.../default/data/ui/views/process_graph.xml` | Graph dashboard. URL tokens: `guid` (focus ProcessGuid), `host`, `e`/`l` (epoch window). It holds the searches `tree_search` (all EventID 1 in the window, `head 20000`), `inj_search` (EventID 8) and `timeline_base`. |
| `.../default/data/ui/views/process_pivot.xml` | Pivot. URL token `pv` only. |
| `.../appserver/static/process_tree.js` | Graph: `build()` (prune to the focus family, `+`/`▸N` flags), `layout()` (tidy tree), SVG drawing, zoom/pan, and the lazy sibling search `sib_search` (a SearchManager, started only on a click). `build`/`layout` are also exported for Node. |
| `.../default/macros.conf` | `sysmon_index`, `sysmon_host(1)` (validated exact host), `sysmon_activity` (type + item per event), `lol_file(2)`, `lol_domain(1)`, `lol_dll(1)`. |
| `.../default/transforms.conf`, `lookups/lol.csv` | Lookup `lol` (case-insensitive, `WILDCARD(key)`). The CSV ships with a header only. |
| `lol-update/` | `lol-update.py` builds `lol.csv` from 4 feeds (env `LOL_CSV` = output path), plus systemd units and an offline test. |
| `tests/` | `process_tree.test.js` (Node, no deps), `sysmon-dashboard-test.ps1` (Windows activity generator). |

## Adapting to a new Splunk

1. **Index:** change only the `sysmon_index` macro. Every search, including the one built in the JS, uses it.
2. **Field names:** run `` `sysmon_index` | head 1000 | fieldsummary | table field `` and compare with the list in README > Requirements. If the data uses other names (e.g. `EventCode` instead of `EventID`), add `FIELDALIAS` stanzas in `local/props.conf` for that sourcetype rather than editing every search. Don't assume an add-on's field names: check them on real events.
3. **Overview tab:** it uses `| tstats count where ... by EventID`, which needs `EventID` indexed. If it isn't, replace that query in `process_list.xml` with `` `sysmon_index` `sysmon_host($host$)` | stats count by EventID | `sysmon_activity` | stats sum(count) AS count by type | sort -count | eval {type}=count | fields - count ``.
4. **Host values:** `sysmon_host` accepts only `^[A-Za-z0-9._-]+$`, and the JS checks the same pattern. If hosts contain other characters, change both together.
5. **App name:** links inside the dashboards use `/app/sysmon_process_explorer/...`. If you rename the app folder, update them (search for `/app/`).
6. **Splunk Cloud:** custom JS in Classic dashboards may need vetting. Without the JS, the graph dashboard loads but the tree is empty; the list and pivot still work.

## Rules that are easy to break

- **No `$` in Simple XML except token references.** A `$` inside a regex in `<condition match>` silently breaks tokens. Do input validation in SPL or macros (`validation =`), not in the dashboard.
- **Show/hide** with `<condition>` + `<set>`/`<unset>`; `<eval>` returning `null()` was unreliable.
- **Key processes by `ProcessGuid`, never by PID.** PIDs are reused.
- **Untrusted event data:** set SVG text with `textContent` only, never `innerHTML`. Any value the JS puts into SPL must be shape-checked: GUID `^\{[0-9a-fA-F-]+\}$`, host as above, times as integers.
- After a JS change, users need `/en-US/_bump` plus a hard reload; otherwise you will debug old code.
- Long values without spaces need `overflow-wrap:anywhere`, because Splunk only wraps at spaces.
- `lol-update.py` must keep a feed's old rows when that feed fails, and must write atomically. Don't make a failing feed empty the lookup.

## Checks before you finish

```bash
node tests/process_tree.test.js
python3 -I lol-update/lol-update-test.py
xmllint --noout sysmon_process_explorer/default/data/ui/views/*.xml
```

Then load the dashboards in a browser against real data: the tests cover logic, not Splunk rendering.
