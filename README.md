# Sysmon Process Explorer for Splunk

A small Splunk app for investigating Windows processes from Sysmon logs: find a process, see its family tree, and follow what it did.
Built for a home SOC lab and shared as is, to use or to borrow ideas from.

## What you get

**Sysmon processes** (`process_list`, the app's home page). Type one exact host name and pick a time range. The tabs are:
- **Overview**: event counts by activity type.
- **Processes**: process starts with command line and parent.
- **Network**: connections and DNS queries.
- **Files**: file creates, deletes and time changes.
- **DLLs**: image loads; unsigned ones are marked.
- **Registry**: registry changes.
- **Injection**: remote threads and process access.
- **LOL\***: anything that matches a "living off the land" list.

Each tab has its own "contains" filter. Click a PID to open the graph. Click a path, IP, domain or registry key to open the pivot.

**Sysmon process graph** (`process_graph`). A left-to-right tree of the process you opened (yellow), its ancestors and its parent's whole subtree.
- A **+** next to a node loads its siblings on demand: the other processes its parent started. This runs a Splunk search over the 7 days before the process.
- **▸N** draws N child processes that aren't shown yet.
- Red arrows are remote thread injection (Sysmon EventID 8).
- Orange nodes are parents that started before the loaded window.
- You can zoom with the mouse wheel and drag to move.
- The side panel shows the clicked process's details, its raw event and everything it did (network, files, DLLs, registry, ...).
- The **Timeline** view shows the activity of every process in the graph over time.

**Sysmon pivot** (`process_pivot`). Every process that touched one value (IP, domain, file or DLL path, registry key, image).

**LOL highlighting.** Purple rows match one of these community lists:
- [LOLBAS](https://lolbas-project.github.io/): Windows binaries that attackers abuse.
- [LOLRMM](https://lolrmm.io/): remote management tools (files, domains, hashes).
- [HijackLibs](https://hijacklibs.net/): DLLs that can be hijacked. These are flagged only when loaded from an unexpected folder.
- [LOLFSaaS](https://lolfsaas.github.io/): SaaS domains abused for C2 or exfiltration.

A script rebuilds the list weekly. The app ships without any list data.

## Screenshots

Host, user and tenant names are redacted.

**Process graph**: the opened process (yellow), its family, a "+" that loads siblings and a "▸3" that shows children, with the side panel on the right.
![Process graph](docs/screenshots/graph.webp)

**Timeline**: every event of every process in the graph, by type over time.
![Timeline view](docs/screenshots/timeline.webp)

**Overview**: activity by type and LOL matches by project.
![Overview tab](docs/screenshots/overview.webp)

**Processes**: command lines with parents; `cmd.exe` is flagged by LOLBAS.
![Processes tab](docs/screenshots/processes.webp)

**Network**: DNS and connections; a remote-access tool's domains are flagged by LOLRMM.
![Network tab](docs/screenshots/network.webp)

**Files**: file creates and deletes, filtered to `Temp`.
![Files tab](docs/screenshots/files.webp)

**Registry**: registry writes, filtered to `RunOnce`.
![Registry tab](docs/screenshots/registry.webp)

**Injection**: remote threads and process access, with a risk marker.
![Injection tab](docs/screenshots/injection.webp)

**LOL\***: everything that matched a LOL list, with the entry and a link to it.
![LOL tab](docs/screenshots/lol.webp)

## Requirements

- Splunk Enterprise with Classic (Simple XML) dashboards. Built and tested on 10.6; the graph uses a custom JavaScript file, which Splunk Cloud may not allow.
- Sysmon events in Splunk, one event per Sysmon record, with **flat field names as Sysmon writes them**: `EventID`, `ProcessGuid`, `ParentProcessGuid`, `Image`, `ParentImage`, `ProcessId`, `CommandLine`, `OriginalFileName`, `TargetFilename`, `TargetObject`, `ImageLoaded`, `QueryName`, `DestinationIp`, `SourceProcessGuid`, `TargetProcessGuid` and so on. `host` must be the computer name.
- The **Overview** tab uses `tstats ... by EventID`, so it needs `EventID` as an **indexed** field. Without that, Overview stays empty and the other tabs still work. See [AGENTS.md](AGENTS.md) for the one-line change.
- Python 3 on the Splunk server, for the weekly LOL list update (optional).

**Your Sysmon config decides what the graph can show.** Many popular configs only log process starts for a list of interesting binaries; sysmon-modular's default config is one example. Processes not on that list never appear, and their children hang under an orange "parent started before the window" node.

## Install

1. Copy the `sysmon_process_explorer` folder into `$SPLUNK_HOME/etc/apps/` and restart Splunk.
2. Point the app at your data. Edit the `sysmon_index` macro under Settings > Advanced search > Search macros, or in `local/macros.conf`. The default is `index=sysmon`.
3. Fill the LOL list. The app ships with an empty list, so until you do this the LOL\* tab is empty and nothing is purple. Copy `lol-update/lol-update.py` to `/usr/local/bin/`, run `sudo python3 -I /usr/local/bin/lol-update.py --check`, then run it without `--check`. To keep it current, install `lol-update.service` and `lol-update.timer` (systemd, weekly). The output path is `$SPLUNK_HOME/etc/apps/sysmon_process_explorer/lookups/lol.csv`; set the `LOL_CSV` environment variable if yours differs.
4. Open the app, type a host name and go.

After you change the JavaScript, open `/en-US/_bump` and hard-reload the page, or the browser keeps the old version.

## Test it

- `tests/sysmon-dashboard-test.ps1` generates harmless activity on a Windows host, marked `sysmon-dash-test`. `-RunKey` and `-Injection` are opt-in and may trigger your EDR.
- `node tests/process_tree.test.js` checks the tree logic.
- `python3 -I lol-update/lol-update-test.py` checks the feed parsers. Both checks are offline.

## Security notes

- Event data is untrusted. The graph writes labels with `textContent` only, and every value the JavaScript puts into a search (GUID, host, times) is shape-checked first.
- The host input refuses wildcards (`sysmon_host` macro), so a stray `*` can't scan every host.
- The pivot dashboard takes only the value from its URL; the fields it searches are fixed.
- The LOL feeds are fetched over HTTPS and only written as CSV cells. If a feed breaks or returns a block page, its previous rows are kept.

## Credits

The process-tree idea was inspired by the PSTree Nodaliser Splunk app. LOL data comes from the LOLBAS, LOLRMM, HijackLibs and LOLFSaaS projects, under their own licenses; this app downloads it and doesn't redistribute it.

## License

MIT, see [LICENSE](LICENSE).
