# -*- coding: utf-8 -*-
# Copyright (c) 2019, Youssef Restom and contributors
# For license information, please see license.txt
"""Rendering for user-authored notification subjects, messages and conditions.

Notification templates are written by non-System-Manager roles and rendered
while another user saves or opens a document. They must not reach Frappe's
template globals (``frappe.db``, ``frappe.get_doc``, the request, the session)
or any Document method, so they get their own sandbox and plain data only.
"""
from __future__ import unicode_literals

import datetime
import decimal

import frappe
from frappe.utils import cint, cstr, flt, global_date_format, markdown, nowdate
from jinja2 import ChainableUndefined
from jinja2.sandbox import ImmutableSandboxedEnvironment
from six import string_types

_PLAIN_TYPES = string_types + (
	bool, int, float, decimal.Decimal,
	datetime.date, datetime.datetime, datetime.time, datetime.timedelta,
)
_MAX_DEPTH = 6

_jenv = None


class _NotificationUndefined(ChainableUndefined):
	"""Names outside the context render as empty text, even when called."""
	__slots__ = ()

	def __call__(self, *args, **kwargs):
		return self


def get_notification_jenv():
	global _jenv
	if _jenv is None:
		jenv = ImmutableSandboxedEnvironment(undefined=_NotificationUndefined)
		jenv.filters.update({
			"global_date_format": global_date_format,
			"markdown": markdown,
			"len": len,
			"int": cint,
			"str": cstr,
			"flt": flt,
		})
		jenv.globals = {"nowdate": nowdate}
		_jenv = jenv
	return _jenv


def render_notification_template(template, context):
	return get_notification_jenv().from_string(template or "").render(context)


def to_plain(value, depth=0):
	"""Copy ``value`` into dicts, lists and scalars, dropping every other object."""
	if value is None or isinstance(value, _PLAIN_TYPES):
		return value
	if depth >= _MAX_DEPTH:
		return None
	if hasattr(value, "as_dict") and callable(value.as_dict):
		value = value.as_dict()
	elif not isinstance(value, (dict, list, tuple)) and hasattr(value, "__dict__"):
		value = vars(value)

	if isinstance(value, dict):
		out = frappe._dict()
		for key, item in value.items():
			if isinstance(key, string_types) and not key.startswith("_"):
				out[key] = to_plain(item, depth + 1)
		return out
	if isinstance(value, (list, tuple)):
		return [to_plain(item, depth + 1) for item in value]
	return None


def get_plain_context(doc, **extra):
	context = {"doc": to_plain(doc), "nowdate": nowdate}
	for key, value in extra.items():
		context[key] = to_plain(value)
	return context
