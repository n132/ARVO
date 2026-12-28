# Working on ARVO

Five rules. They exist because several agents and sweeps share this checkout and
this machine at the same time.

## 1. Do not apply a patch until the user says so

Diagnose, then **show the patch as a diff and stop**. "Is this a bug?", "what
would fix it?", "propose a patch" and "write me a check for it" are *not*
permission to edit files. Wait for a clear go-ahead ("do it", "apply it",
"ship it").

Writing a verification command is not permission to run it either (see rule 3).

## 2. When you do commit, commit only what you changed

Other agents are working on other issues in this same tree at the same time.
Their half-finished edits are not yours to publish.

- Stage by explicit path: `git add arvo/transform.py arvo/utils_core.py`.
- Never `git add -A`, `git add .`, or `git commit -a`.
- `git status` will show files you never touched. Leave them.
- Check `git log -1` before committing: if the tip is not what you based on,
  re-read the files you are about to commit.

Commit messages: subject under ~70 chars, imperative, naming the behaviour that
changed — not the files. Body is short prose: what broke, why, what the fix
does. End with the attribution line the session asks for.

Include a small ASCII diagram of the bug when the commit fixes one — the shape
of a failure is what a reader needs first, and it is what prose is worst at:

```
Build the patch_url from the forge host, not an exact clone-URL match

  srcmap url                     patch_url
  git://git.ghostscript.com/..  ->  (no match) -> ""      before
  git://git.ghostscript.com/..  ->  host table -> github  after
```

One diagram, a few lines, inside the commit body. A pipeline fix is often
clearest as the stage it fails at:

```
  clone -> fixDockerfile -> updateRevisionInfo -> docker build -> compile
                                   ^ keyword miss: falls back to mounting
```

Do not put this kind of commentary in the source either — see rule 5.

## 3. Do not run anything that takes more than ~5 seconds

Without an explicit go-ahead, you may run only quick, read-only things: `git
status`/`log`/`show`, `grep`, `cat`, a single `git ls-remote`, one `curl -I`, a
python snippet that imports `arvo` and calls one narrow function.

Ask first for anything else, and say roughly what it will cost:

- `unitTest.py` (any cmd), `xExplore`, `reproduce`, `verify`, `checkBuild`
- `docker build` / `docker run` / `docker pull`, image pushes
- a full `git clone` of an upstream repo (these are hundreds of MB)
- any sweep over the issue set

Verify at the smallest scope that settles the question: call the one function,
read the file or DB row it writes, hit the endpoint directly. Never launch the
pipeline to re-confirm something a targeted test already proved.

## 4. Do not hand-edit the dataset

Unless the user asks for it in so many words, treat these as read-only:

- `arvo/arvo.db`, `arvo/false_positive.db`, `arvo/upstream_false_positives.db`
- `arvo/NewTracker/Issues/**` (issue reports and srcmaps)
- `arvo/oss_fuzz_mappings.csv`, `arvo/oss_fuzz_meta.tar`
- `arvo/Explorer/*.log`, `arvo/CrashLog/*`, `arvo/Log/*`

They are produced by the pipeline and read by other runs; a hand-edit is
invisible to the next agent and unreproducible. Fix the code that writes them,
then let a run regenerate the rows. If a row really has to change by hand, say
why and wait.

## 5. Do not write comments in the code

Add none. Not a block above a function, not a note on a tricky line, not a
"why" next to a workaround. Existing comments stay — deleting them is its own
change, and not one you were asked to make.

The explanation still has to go somewhere: put it in the commit message, where
rule 2 already asks for it, or in your reply. A comment rots in place while the
code moves on; a commit message is dated and stays true.

## House notes

- Python lives in `.venv`: run `.venv/bin/python`, not `python3`.
- `unitTest*` is gitignored. It is the local driver; edits to it never show in
  `git status`, so mention them explicitly when you report your work.
- Some sources are CRLF (`arvo/transform.py` among them). Read and write bytes,
  or the whole file reflows and the diff becomes unreadable.
- URL rot in OSS-Fuzz sources is fixed in `arvo/transform.py`: `TRANS_TABLE`
  rewrites the srcmap url, `globalStrReplace` rewrites the Dockerfile text. A
  dead host usually needs both, and `updateRevisionInfo` greps the Dockerfile
  for the rewritten srcmap url, so the two have to agree.
