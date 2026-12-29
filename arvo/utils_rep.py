# Functions to Reproduction Test
import json
import traceback
from pathlib import Path
import random
from .utils import OSS_LOCK,ARVO
from .reproducer import verify
from filelock import Timeout, FileLock
# from report_gen import getReports
from .Locator import report
from .utils import *
Explorer = Path(ARVO/ "Explorer")
if not Explorer.exists():
    Explorer.mkdir()
def removeSucceed(localIds):
    return [_  for _ in localIds if _ not in getDone()]
def removeReported(localIds):
    return [_  for _ in localIds if _ not in getReports()]
def touchLogfile(log_file):
    if not log_file.exists():
        log_file.touch()
    return log_file
def updateLogfile(localid,res,log_file):
    tmp = dict()
    tmp[localid] = res
    with open(log_file,'a') as f:
        f.write(json.dumps(tmp)+"\n")
def updateTodo(issues,log_file,retry_failed=False):
    """The issues from `issues` that still need a run.

    A log line is {"<localId>": <result>}.  An id may be logged more than once,
    so the last line for it wins and a later success supersedes an earlier
    failure.  By default every id already in the log counts as done.  With
    retry_failed, the ids whose last recorded result was falsy are handed back
    out: a failure recorded before a fix landed is not evidence about the code
    as it stands now.
    """
    result = dict()
    with open(log_file,'r') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            entry = json.loads(line)
            key   = list(entry.keys())[0]
            result[int(key)] = entry[key]
    if retry_failed:
        done = {k for k,v in result.items() if v}
    else:
        done = set(result)
    return [_  for _ in issues if _ not in done]
def reportExplore(issues,log_file,remove_reported=True):
    log_file    = Explorer / log_file
    log_file    = touchLogfile(log_file)
    if remove_reported:
        issues      = removeReported(issues)
    todo        = updateTodo(issues,log_file)
    doing = []
    while len(todo)> 0 :
        choice = random.choice(todo)
        INFO(f"[+] Locating the patch of {choice}")
        INFO(f"[+] {len(todo)} issues left")
        lock = FileLock(OSS_LOCK / f"{choice}.lock")
        try:
            with lock.acquire(timeout=.3):
                res   = report(choice)
        except Timeout:
            doing.append(choice)
            INFO(f"[+] Another thead is working on this issue, skip...")
            todo = [x for x in todo if x not in doing]
            continue
        updateLogfile(choice,res,log_file)
        todo = updateTodo(issues,log_file)
        doing = []
def unitExplore(issues,log_file,remove_result=True):
    log_file    = Explorer / log_file
    log_file    = touchLogfile(log_file)
    if remove_result:
        issues      = removeSucceed(issues)
    todo        = updateTodo(issues,log_file)
    doing = []
    while len(todo)> 0 :
        choice = random.choice(todo)
        INFO(f"[+] Verfiying {choice}")
        INFO(f"[+] {len(todo)} issues left")
        lock = FileLock(OSS_LOCK / f"{choice}.lock")
        try:
            with lock.acquire(timeout=.3):
                res   = verify(choice)
        except Timeout:
            doing.append(choice)
            INFO(f"[+] Another thead is working on this issue, skip...")
            todo = [x for x in todo if x not in doing]
            continue
        updateLogfile(choice,res,log_file)
        todo = updateTodo(issues,log_file)
        doing = []
def xExplore(issues, log_file, hook, retry_failed=False, **hook_kwargs):
    if not log_file.endswith(".log"):
        log_file = log_file+".log"
    log_file    = Explorer / log_file
    log_file    = touchLogfile(log_file)
    todo        = updateTodo(issues,log_file,retry_failed)
    doing = []
    # retry_failed hands a failed id back out, so without this the run would
    # pick it again the moment it fails again, forever.
    attempted = set()
    while len(todo)> 0 :
        choice = random.choice(todo)
        INFO(f"[+] Checking {choice}")
        INFO(f"[+] {len(todo)} issues left")
        lock = FileLock(OSS_LOCK / f"{choice}.lock")
        try:
            with lock.acquire(timeout=.3):
                res     = hook(choice, **hook_kwargs)
        except Timeout:
            doing.append(choice)
            INFO(f"[+] Another thead is working on this issue, skip...")
            todo = [x for x in todo if x not in doing]
            continue
        except Exception as e:
            # A sweep runs for days over thousands of issues.  Before this, one
            # issue raising anything at all ended the whole run and the rest
            # were never attempted.  Record the failure and carry on; once the
            # cause is fixed, retry_failed brings this id back.
            WARN(traceback.format_exc())
            res = eventLog(f"{choice} raised {type(e).__name__}: {e}")
        updateLogfile(choice,res,log_file)
        attempted.add(choice)
        todo = [_ for _ in updateTodo(issues,log_file,retry_failed)
                if _ not in attempted]
        doing = []
def archive(issues,log_file):
    log_file    = Explorer / log_file
    log_file    = touchLogfile(log_file)
    todo        = updateTodo(issues,log_file)
    doing = []
    while len(todo)> 0 :
        choice = random.choice(todo)
        INFO(f"[+] Verfiying {choice}")
        INFO(f"[+] {len(todo)} issues left")
        lock = FileLock(OSS_LOCK / f"{choice}.lock")
        try:
            with lock.acquire(timeout=.3):
                res   = verify(choice,True)
        except Timeout:
            doing.append(choice)
            INFO(f"[+] Another thead is working on this issue, skip...")
            todo = [x for x in todo if x not in doing]
            continue
        updateLogfile(choice,res,log_file)
        todo = updateTodo(issues,log_file)
        doing = []

def extractSucceedIssues(log_file):
    with open(log_file,'r') as f:
        res = [ int(list(json.loads(x).keys())[0]) for x in f.readlines() if list(json.loads(x).values())[0]== True]
    res = list(set(res))
    return res

if __name__ == "__main__":
    pass
