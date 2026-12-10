import frappe
from frappe.utils.pdf import get_pdf


@frappe.whitelist()
def download_pdf(doctype, name, format=None, doc=None, no_letterhead=0):
	# frappe/utils/print_format.py:88-93 at v12.28.1.
	# Called in-process by the app. The whitelist decorator does not re-check
	# the session on a direct Python call; it only registers the function.
	html = frappe.get_print(doctype, name, format, doc=doc, no_letterhead=no_letterhead)
	frappe.local.response.filename = "{name}.pdf".format(
		name=name.replace(" ", "-").replace("/", "-")
	)
	frappe.local.response.filecontent = get_pdf(html)
	frappe.local.response.type = "pdf"
