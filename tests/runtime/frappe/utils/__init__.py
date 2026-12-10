# Helpers copied from Frappe v12.28.1 frappe/utils/data.py and html_utils.py.
# v12.14.0 (the v12 release just before this app's commit) uses the same
# DATETIME_FORMAT and the same get_signature algorithm.

import datetime
import re

DATE_FORMAT = "%Y-%m-%d"
TIME_FORMAT = "%H:%M:%S.%f"
DATETIME_FORMAT = DATE_FORMAT + " " + TIME_FORMAT


def cint(value):
	try:
		return int(value or 0)
	except (TypeError, ValueError):
		return 0


def get_datetime(value):
	if isinstance(value, datetime.datetime):
		return value
	if isinstance(value, str):
		return datetime.datetime.strptime(value, DATETIME_FORMAT)
	raise TypeError(type(value))


def get_datetime_str(datetime_obj):
	# frappe/utils/data.py:252-255 at v12.28.1
	if isinstance(datetime_obj, str):
		datetime_obj = get_datetime(datetime_obj)
	return datetime_obj.strftime(DATETIME_FORMAT)


def sanitize_html(html, linkify=False):
	# frappe/utils/html_utils.py:47-75 at v12.28.1.
	# A value with no markup is returned unchanged. SHA-224 hex has no tags,
	# so BeautifulSoup(...).find() is false and the key is not rewritten.
	if not isinstance(html, str):
		return html
	if "<" not in html:
		return html
	raise AssertionError("guest form values in these tests are not markup")


def scrub_urls(html):
	# frappe/utils/data.py:1007-1036 at v12.28.1.
	# Only href/src attributes are rewritten. Field text is left in place.
	url = "http://site.invalid"
	def _expand(match):
		parts = list(match.groups())
		target = parts[2]
		if not target.startswith("mailto") and not target.startswith("data:"):
			if not target.startswith("/"):
				target = "/" + target
			parts[2] = url + target
		return "".join(parts[0:2] + [parts[2], parts[3]])
	html = re.sub(
		r'(href|src)([\s]*=[\s]*[\'"]?)((?!http)[^\'" >]+)([\'"]?)',
		_expand,
		html,
	)
	return html
