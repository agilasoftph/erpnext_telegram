from __future__ import unicode_literals
import hashlib
import hmac
import json
import frappe
from frappe import _
from frappe.utils.print_format import download_pdf


def get_pdf_key(doctype, name):
	# Document.get_signature() is a hash of the creation timestamp with no
	# server secret, so it must never be accepted as authorization.
	secret = frappe.local.conf.get("encryption_key")
	if not secret:
		return None
	message = json.dumps(["erpnext_telegram_integration.get_pdf.pdf", doctype, name])
	return hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()


def is_valid_pdf_key(doctype, name, key):
	if not key or not isinstance(key, str):
		return False
	expected = get_pdf_key(doctype, name)
	if not expected:
		return False
	return hmac.compare_digest(expected.encode(), key.encode())


@frappe.whitelist(allow_guest=True)
def pdf(doctype, name, key=None):
	doc = frappe.get_doc(doctype, name)

	# Frappe's print permission check accepts form_dict.key when it equals
	# doc.get_signature(); drop it so only the checks below can authorize.
	frappe.local.form_dict.pop("key", None)

	signed = is_valid_pdf_key(doc.doctype, doc.name, key)
	if not signed and not (
		frappe.has_permission(doc.doctype, "read", doc)
		and frappe.has_permission(doc.doctype, "print", doc)
	):
		return 403

	ignore_print_permissions = frappe.flags.ignore_print_permissions
	if signed:
		frappe.flags.ignore_print_permissions = True
	try:
		download_pdf(doc.doctype, doc.name, format=None, doc=doc, no_letterhead=0)
	finally:
		frappe.flags.ignore_print_permissions = ignore_print_permissions
