#
# DNSValidator -- modified version.
# Copyright (C) James McLean (@vortexau) and Michael Skelton (@codingo_)
# Original project: https://github.com/vortexau/dnsvalidator
# This repository:  https://github.com/MEl-Deeb/dnsvalidator
# Modifications made in 2026-12-01.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU General Public License as published by the Free Software
# Foundation, version 3. See the LICENSE file for the full text.
#
import atexit
import os
import tempfile
import threading
from enum import IntEnum
from time import localtime, strftime

from colorclass import Color, disable_all_colors

from dnsvalidator.lib.core.__version__ import __version__

# Temp files that still need removal if the interpreter exits without a clean
# finalize (uncaught exception, interpreter shutdown, unhandled signal).
_PENDING_TEMP_FILES: set = set()
_ATEXIT_REGISTERED = False


def _remove_pending_temp_files():
    for path in list(_PENDING_TEMP_FILES):
        try:
            os.remove(path)
        except OSError:
            # Already gone, or permanently unremovable (e.g. locked by the OS).
            pass
        finally:
            # Drop the entry regardless so a single bad path cannot pin the set.
            _PENDING_TEMP_FILES.discard(path)


def _register_atexit_cleanup():
    global _ATEXIT_REGISTERED
    if not _ATEXIT_REGISTERED:
        atexit.register(_remove_pending_temp_files)
        _ATEXIT_REGISTERED = True


class OutputHelper(object):
    def __init__(self, arguments):
        if getattr(arguments, "nocolor", False):
            disable_all_colors()

        self.verbose = bool(getattr(arguments, "verbose", False))
        self.silent = bool(getattr(arguments, "silent", False))
        self.seperator = "======================================================="
        self.output = getattr(arguments, "output", None)
        self._lock = threading.Lock()
        self._accepted = []
        self._accepted_set = set()
        self._temp_output_path = None
        self._temp_output_file = None
        self._finalized = False
        self._finalized_ok = False

        if self.output:
            self._init_temp_output()

    def _init_temp_output(self):
        output_dir = os.path.dirname(os.path.abspath(self.output)) or "."
        os.makedirs(output_dir, exist_ok=True)
        fd, temp_path = tempfile.mkstemp(
            prefix=".dnsvalidator-", suffix=".tmp", dir=output_dir
        )
        self._temp_output_path = temp_path
        _PENDING_TEMP_FILES.add(temp_path)
        _register_atexit_cleanup()
        self._temp_output_file = os.fdopen(fd, "w", encoding="utf-8", newline="\n")

    def print_banner(self):
        if self.silent:
            return
        print(self.seperator, flush=True)
        print(
            "dnsvalidator v%s\tby James McLean (@vortexau) "
            "\n                \t& Michael Skelton (@codingo_)" % __version__,
            flush=True,
        )
        print(self.seperator, flush=True)

    def terminal(self, level, target, message=""):
        if level == Level.VERBOSE and not self.verbose:
            return

        # In silent mode, only accepted targets are printed.
        if self.silent:
            if level == Level.ACCEPTED:
                with self._lock:
                    accepted = self._record_accept(target)
                if accepted:
                    print(target, flush=True)
            return

        formatting = {
            Level.VERBOSE: Color("{autoblue}[VERBOSE]{/autoblue}"),
            Level.INFO: Color("{autoyellow}[INFO]{/autoyellow}"),
            Level.ACCEPTED: Color("{autogreen}[ACCEPTED]{/autogreen}"),
            Level.REJECTED: Color("{autored}[REJECTED]{/autored}"),
            Level.ERROR: Color("{autobgyellow}{autored}[ERROR]{/autored}{/autobgyellow}"),
        }

        leader = formatting.get(level, "[#]")
        format_args = {
            "time": strftime("%H:%M:%S", localtime()),
            "target": target,
            "message": message,
            "leader": leader,
        }

        if target == 0:
            template = "[{time}] {leader} {message}"
        else:
            template = "[{time}] {leader} [{target}] {message}"

        with self._lock:
            if level == Level.ACCEPTED:
                self._record_accept(target)
            print(template.format(**format_args), flush=True)

    def _record_accept(self, target):
        value = str(target).strip()
        if not value or value in self._accepted_set:
            return False
        self._accepted_set.add(value)
        self._accepted.append(value)
        if self._temp_output_file is not None:
            self._temp_output_file.write(value + "\n")
            self._temp_output_file.flush()
        return True

    def get_accepted(self):
        with self._lock:
            return list(self._accepted)

    def finalize_output(self, success=False):
        """Flush/close the temp file and either publish it or discard it.

        Returns True when the requested outcome was achieved. Never raises for
        filesystem errors: the temp file is cleaned up and False is returned so
        callers can surface a clear exit code instead of leaking temp files.
        """
        with self._lock:
            if self._finalized:
                return self._finalized_ok
            self._finalized = True
            self._finalized_ok = True

            if self._temp_output_file is not None:
                try:
                    self._temp_output_file.flush()
                    os.fsync(self._temp_output_file.fileno())
                except OSError:
                    self._finalized_ok = False
                finally:
                    try:
                        self._temp_output_file.close()
                    except OSError:
                        self._finalized_ok = False
                    self._temp_output_file = None

            if not self._temp_output_path:
                return self._finalized_ok

            if success and self._accepted:
                try:
                    os.replace(self._temp_output_path, os.path.abspath(self.output))
                except OSError:
                    self._finalized_ok = False
                    try:
                        os.remove(self._temp_output_path)
                    except OSError:
                        pass
                else:
                    _PENDING_TEMP_FILES.discard(self._temp_output_path)
            else:
                # Preserve existing output on failure/interruption, or when no valid
                # servers were discovered (avoid truncating prior results).
                try:
                    os.remove(self._temp_output_path)
                except FileNotFoundError:
                    pass
                except OSError:
                    self._finalized_ok = False
                else:
                    _PENDING_TEMP_FILES.discard(self._temp_output_path)
            self._temp_output_path = None
            return self._finalized_ok


class Level(IntEnum):
    VERBOSE = 0
    INFO = 1
    ACCEPTED = 2
    REJECTED = 3
    ERROR = 4
