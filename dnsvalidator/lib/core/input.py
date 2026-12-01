#!/usr/bin/env python3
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
import argparse
import ipaddress
import sys
from pathlib import Path
from urllib.parse import urlparse

import requests

from .__version__ import __version__

DEFAULT_TARGET_LIST_URL = "https://public-dns.info/nameservers.txt"
DEFAULT_BASELINES = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
# Root domain used for the NXDOMAIN probe (<query>.<rootdomain>) and for the
# positive-answer comparison. It MUST return NXDOMAIN for random subdomains.
# example.com/example.org/example.net intentionally do NOT work here: they are
# RFC 2606 reserved names served by IANA with a wildcard-less zone that answers
# NOERROR/NODATA for unknown names instead of NXDOMAIN. iana.org is a neutral,
# non-commercial, long-lived zone with a single stable A record and correct
# NXDOMAIN behaviour.
DEFAULT_ROOTDOMAIN = "iana.org"
# NXDOMAIN poisoning checks: random subdomains of these domains must be NXDOMAIN.
# Each entry must (a) return NXDOMAIN for random labels and (b) be stable from
# most vantage points. Domains that answer NOERROR/NODATA or time out would make
# every candidate fail and must not be listed here.
DEFAULT_NXDOMAIN_CHECKS = [
    "facebook.com",
    "paypal.com",
    "google.com",
    "iana.org",
    "icann.org",
]


class InputHelper(object):
    @staticmethod
    def is_url(value):
        try:
            result = urlparse(str(value))
        except Exception:
            return False
        return result.scheme in ("http", "https") and bool(result.netloc)

    @staticmethod
    def process_targets(parser, arg):
        if InputHelper.is_url(arg):
            targets = InputHelper.process_url(parser, arg)
        else:
            filename = InputHelper.validate_filename(parser, arg)
            targets = InputHelper.process_file(filename)

        if len(targets) == 0:
            parser.error("No target provided, or empty target list")
        return targets

    @staticmethod
    def validate_url(string):
        # Backward-compatible name; prefer is_url().
        # Legacy returned the URL scheme (truthy) or False.
        try:
            result = urlparse(str(string))
        except Exception:
            return False
        if result.scheme in ("http", "https") and result.netloc:
            return result.scheme
        return False

    @staticmethod
    def validate_filename(parser, arg):
        filename_arg = Path(arg)
        filename_resolved = filename_arg.expanduser().resolve()
        if not filename_resolved.is_file():
            parser.error("The file %s does not exist or is not a valid URL!" % arg)
        return str(filename_resolved)

    @staticmethod
    def process_url(parser, arg, timeout=10):
        try:
            items = requests.get(arg, timeout=timeout)
        except Exception as e:
            parser.error(f"Tried to fetch {arg} but got {e}. Are you sure this is a valid URL?")
            return []

        if items.status_code != 200:
            parser.error(
                f"Tried to fetch {arg} but got HTTP {items.status_code} {items.reason}."
            )
        return items.text.split()

    @staticmethod
    def process_file(arg):
        with open(arg, "r", encoding="utf-8", errors="replace") as file:
            return [line.rstrip("\n\r") for line in file]

    @staticmethod
    def check_positive(parser, arg):
        try:
            i = int(arg)
        except (TypeError, ValueError):
            raise parser.ArgumentTypeError("%s is not a valid positive integer!" % arg)
        if i <= 0:
            raise parser.ArgumentTypeError(
                "%s is not a valid positive integer!" % arg
            )
        return i

    @staticmethod
    def parse_csv_list(value):
        if value is None:
            return []
        if isinstance(value, (list, tuple, set)):
            items = []
            for entry in value:
                items.extend(InputHelper.parse_csv_list(entry))
            return items
        text = str(value).strip()
        if not text:
            return []
        return [part.strip() for part in text.split(",") if part.strip()]

    @staticmethod
    def validate_ipv4_address(value):
        try:
            ip = ipaddress.ip_address(str(value).strip())
        except ValueError:
            return None
        if ip.version != 4:
            return None
        return str(ip)

    @staticmethod
    def return_targets(arguments):
        targets = set()
        exclusions = set()

        if getattr(arguments, "target", None):
            targets.add(arguments.target)
        else:
            target_list = getattr(arguments, "target_list", None)
            if target_list is None:
                parser = getattr(arguments, "_parser", None)
                if parser is not None:
                    target_list = InputHelper.process_targets(
                        parser, DEFAULT_TARGET_LIST_URL
                    )
                else:
                    target_list = []
            for item in target_list:
                targets.add(item)

        if getattr(arguments, "exclusion", None):
            exclusions.add(arguments.exclusion)
        elif getattr(arguments, "exclusions_list", None):
            for item in arguments.exclusions_list:
                exclusions.add(item)

        targets -= exclusions
        if len(targets) == 0:
            raise ValueError("No target remaining after removing all exceptions.")
        return targets

class InputParser(object):
    def __init__(self):
        self._parser = self.setup_parser()

    def parse(self, argv):
        args = self._parser.parse_args(argv)
        args._parser = self._parser

        # Preserve backward-compatible behavior: when -tL is omitted and -t is not used,
        # the legacy public DNS list is the default source.
        if args.target is None and args.target_list is None:
            args.target_list = InputHelper.process_targets(
                self._parser, DEFAULT_TARGET_LIST_URL
            )

        # Normalize list-like config arguments.
        args.baselines = InputHelper.parse_csv_list(getattr(args, "baselines", None))
        args.positive_baselines = InputHelper.parse_csv_list(
            getattr(args, "positive_baselines", None)
        )
        args.nxdomain_checks = InputHelper.parse_csv_list(
            getattr(args, "nxdomain_checks", None)
        )

        if not args.baselines:
            args.baselines = list(DEFAULT_BASELINES)
        if not args.positive_baselines:
            args.positive_baselines = [args.rootdomain]
        if not args.nxdomain_checks:
            args.nxdomain_checks = list(DEFAULT_NXDOMAIN_CHECKS)

        # Deduplicate while preserving order.
        args.baselines = list(dict.fromkeys(args.baselines))
        args.positive_baselines = list(dict.fromkeys(args.positive_baselines))
        args.nxdomain_checks = list(dict.fromkeys(args.nxdomain_checks))

        return args

    @staticmethod
    def setup_parser():
        parser = argparse.ArgumentParser()

        targets = parser.add_mutually_exclusive_group(required=False)
        targets.add_argument(
            "-t",
            dest="target",
            required=False,
            help="Specify a target DNS server to try resolving.",
        )
        targets.add_argument(
            "-tL",
            dest="target_list",
            required=False,
            help="Specify a list of target DNS servers to try to resolve. "
            "May be a file, or URL to listing",
            type=lambda x: InputHelper.process_targets(parser, x),
        )

        exclusions = parser.add_mutually_exclusive_group()
        exclusions.add_argument(
            "-e",
            dest="exclusion",
            required=False,
            help="Specify an exclusion to remove from any target lists.",
        )
        exclusions.add_argument(
            "-eL",
            dest="exclusions_list",
            required=False,
            help="Specify a list of exclusions to avoid resolving. "
            "May be a file or URL to listing",
            type=lambda x: InputHelper.process_targets(parser, x),
        )

        parser.add_argument(
            "-o",
            "--output",
            dest="output",
            help="Destination file to write successful DNS validations to.",
        )

        parser.add_argument(
            "-r",
            dest="rootdomain",
            required=False,
            help="Specify a root domain to compare to (default: %(default)s)",
            default=DEFAULT_ROOTDOMAIN,
        )

        parser.add_argument(
            "-q",
            dest="query",
            required=False,
            help="Specify a label to prepend when checking NXDOMAIN (default: %(default)s)",
            default="dnsvalidator",
        )

        parser.add_argument(
            "-threads",
            dest="threads",
            required=False,
            help="Specify the maximum number of threads to run (DEFAULT:5)",
            default=5,
            type=lambda x: InputHelper.check_positive(parser, x),
        )

        parser.add_argument(
            "-timeout",
            dest="timeout",
            required=False,
            help="Command timeout in seconds (DEFAULT:600)",
            default=600,
            type=lambda x: InputHelper.check_positive(parser, x),
        )

        parser.add_argument(
            "--no-color",
            dest="nocolor",
            action="store_true",
            default=False,
            help="If set then any foreground or background colours will be stripped out.",
        )

        parser.add_argument(
            "--baseline",
            "--baselines",
            dest="baselines",
            action="append",
            required=False,
            help="Trusted baseline resolver IPv4 address. Repeat or use commas. "
            "Defaults to 1.1.1.1,8.8.8.8,9.9.9.9.",
        )
        parser.add_argument(
            "--positive-baseline",
            "--positive-baselines",
            dest="positive_baselines",
            action="append",
            required=False,
            help="Domain expected to resolve for baseline sanity checks. "
            "Repeat or use commas. Defaults to -r/--rootdomain.",
        )
        parser.add_argument(
            "--nxdomain-check",
            "--nxdomain-checks",
            dest="nxdomain_checks",
            action="append",
            required=False,
            help="Root domain used for NXDOMAIN poisoning checks. "
            "Repeat or use commas. Defaults to built-in known domains.",
        )
        parser.add_argument(
            "--min-baselines",
            dest="min_baselines",
            required=False,
            default=2,
            type=lambda x: InputHelper.check_positive(parser, x),
            help="Minimum healthy independent baseline providers required (default: 2).",
        )
        parser.add_argument(
            "--resolver-timeout",
            dest="resolver_timeout",
            required=False,
            default=5.0,
            type=float,
            help="Per-DNS-query timeout in seconds (default: 5.0).",
        )
        parser.add_argument(
            "--resolver-lifetime",
            dest="resolver_lifetime",
            required=False,
            default=10.0,
            type=float,
            help="Total DNS resolution lifetime in seconds (default: 10.0).",
        )

        parser.add_argument(
            "--version",
            action="version",
            version="%(prog)s " + __version__,
        )

        output_types = parser.add_mutually_exclusive_group()
        output_types.add_argument(
            "-v",
            "--verbose",
            dest="verbose",
            action="store_true",
            default=False,
            help="If set then verbose output will be displayed in the terminal.",
        )
        output_types.add_argument(
            "--silent",
            dest="silent",
            action="store_true",
            default=False,
            help="If set only findings will be displayed and banners and other information will be redacted.",
        )

        return parser
