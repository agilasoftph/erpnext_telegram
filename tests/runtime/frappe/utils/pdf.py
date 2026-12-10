from frappe.utils import scrub_urls


def get_pdf(html, options=None, output=None):
	# frappe/utils/pdf.py:24-36 at v12.28.1.
	# scrub_urls rewrites links, then pdfkit embeds the HTML. The stand-in
	# keeps the rendered field text so a leaked document is visible as bytes.
	html = scrub_urls(html)
	if isinstance(html, str):
		html = html.encode()
	return b"%PDF-1.4\n" + html
