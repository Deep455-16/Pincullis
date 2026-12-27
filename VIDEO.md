# Video script (3:00 maximum)

Record a terminal at a large font size.

| Time | Screen | Say |
|---|---|---|
| 0:00 | README title | "Agents run tools they didn't write. Approval happens once; the tool can change later." |
| 0:20 | `drawbridge.yaml` | "Deny by default. Each tool gets only the paths, hosts and arguments listed." |
| 0:45 | `node dist/cli.js demo`, steps 1-2 | "Approved and locked. A normal read works. An SSH key read is blocked, with the rule and the fix." |
| 1:20 | steps 3-4 | "The server changes its tool mid-session: blocked. After a restart, Drawbridge shows the diff and refuses to start." |
| 2:00 | step 5 table | "15 of 17 attacks blocked, 0 of 5 harmless calls blocked. These are our own test cases." |
| 2:30 | two misses, Limitations | "It can't see inside a server or inspect free text. Pair it with a sandbox." |

Recording notes: run `npm ci && npm run build` first. The demo takes under a minute and prints everything at once between slow steps, so pause the recording or scroll while narrating.
