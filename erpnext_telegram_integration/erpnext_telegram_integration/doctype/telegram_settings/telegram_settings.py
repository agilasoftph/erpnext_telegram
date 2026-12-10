# -*- coding: utf-8 -*-
# Copyright (c) 2019, Youssef Restom and contributors
# For license information, please see license.txt

from __future__ import unicode_literals
import frappe
import telegram
from frappe.model.document import Document
from frappe.utils import get_url_to_form
from frappe.utils.data import quoted
from frappe import _
from bs4 import BeautifulSoup


class TelegramSettings(Document):
	pass



TELEGRAM_MANAGER_ROLE = "System Manager"


@frappe.whitelist()
def send_to_telegram(telegram_user, message, reference_doctype=None, reference_name=None, attachment=None):
	if frappe.session.user == "Guest":
		frappe.throw(_("Not permitted"), frappe.PermissionError)

	recipient = frappe.get_doc('Telegram User Settings', telegram_user)
	if ((recipient.get('owner') or '').lower() != frappe.session.user.lower()
		and TELEGRAM_MANAGER_ROLE not in frappe.get_roles()):
		frappe.throw(_("Not permitted to send to this Telegram recipient"), frappe.PermissionError)

	attachment = normalize_attachment(attachment)
	reference_doc = None
	if reference_doctype and reference_name:
		reference_doc = frappe.get_doc(reference_doctype, reference_name)
		ptypes = ('read', 'print') if attachment == 1 else ('read',)
		for ptype in ptypes:
			if not frappe.has_permission(reference_doc.doctype, ptype, doc=reference_doc):
				frappe.throw(_("Not permitted to share {0} {1}").format(
					reference_doc.doctype, reference_doc.name), frappe.PermissionError)

	send_telegram_message(recipient, message, reference_doc, attachment)


def normalize_attachment(attachment):
	if type(attachment) is str:
		try:
			return int(attachment)
		except ValueError:
			return 0
	if attachment:
		return 1
	return attachment


def send_telegram_message(recipient, message, reference_doc=None, attachment=None):
	"""Send to an already authorized recipient row, linking an already authorized document."""
	space = "\n" * 2
	telegram_chat_id = recipient.get('telegram_chat_id')
	telegram_token = frappe.db.get_value('Telegram Settings', recipient.get('telegram_settings'), 'telegram_token')
	bot = telegram.Bot(token=telegram_token)

	if reference_doc:
		doc_url = get_url_to_form(reference_doc.doctype, reference_doc.name)
		telegram_doc_link = _("See the document at {0}").format(doc_url)
		if message:
			soup = BeautifulSoup(message)
			message = soup.get_text('\n') + space + str(telegram_doc_link)
			if normalize_attachment(attachment) == 1:
				attachment_url = get_url_for_telegram(reference_doc)
				message = message + space +  attachment_url
			bot.send_message(chat_id=telegram_chat_id, text=message)
		
	else:
		message = space + str(message) + space
		bot.send_message(chat_id=telegram_chat_id, text=message)



def get_url_for_telegram(doc):
	return "{url}/api/method/erpnext_telegram_integration.get_pdf.pdf?doctype={doctype}&name={name}&key={key}".format(
		url=frappe.utils.get_url(),
		doctype=quoted(doc.doctype),
		name=quoted(doc.name),
		key=doc.get_signature()
	)


