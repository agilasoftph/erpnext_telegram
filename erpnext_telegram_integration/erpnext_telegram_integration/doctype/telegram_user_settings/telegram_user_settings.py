# -*- coding: utf-8 -*-
# Copyright (c) 2019, Youssef Restom and contributors
# For license information, please see license.txt

from __future__ import unicode_literals
import frappe
from frappe import _
from frappe.model.document import Document
import telegram
import binascii
import os

# Field on each party doctype that names the User who represents that party.
PARTY_USER_FIELDS = {
	"Employee": "user_id",
	"Contact": "user",
	"Student": "user",
}


def is_telegram_manager(user):
	return user == "Administrator" or "System Manager" in frappe.get_roles(user)


def get_party_user(party, telegram_user):
	if party == "User":
		return telegram_user
	fieldname = PARTY_USER_FIELDS.get(party)
	if not fieldname:
		return None
	return frappe.db.get_value(party, telegram_user, fieldname)


def can_bind_party(user, party, telegram_user):
	"""Whether `user` may route alerts for `party`/`telegram_user` to a chat."""
	if not user or user == "Guest":
		return False
	if not party and not telegram_user:
		return True
	if is_telegram_manager(user):
		return True
	if not party or not telegram_user:
		return False
	return get_party_user(party, telegram_user) == user


class TelegramUserSettings(Document):
	

	def validate(self):
		self.validate_party_binding()

	def validate_party_binding(self):
		for user in {frappe.session.user, self.owner or frappe.session.user}:
			if not can_bind_party(user, self.party, self.telegram_user):
				frappe.throw(_("{0} is not allowed to link a Telegram chat to {1} {2}").format(
					user, self.party or "", self.telegram_user or ""), frappe.PermissionError)


	def get_token_settings(self):
		return frappe.db.get_value('Telegram Settings', self.telegram_settings,'telegram_token')


	def get_chat_id(self):
		telegram_token = self.get_token_settings()
		bot = telegram.Bot(token = telegram_token)
		updates = bot.get_updates(limit=100)
		for u in updates:
			message = u.message.text
			chat_id = u.message.chat_id
			if self.telegram_token == message:
				self.telegram_chat_id = chat_id
				break
			else:
				self.telegram_chat_id = None




@frappe.whitelist()
def generate_telegram_token(is_group_chat):
	if int(is_group_chat) == 1:
		return "/"+ binascii.hexlify(os.urandom(19)).decode()
	else:
		return binascii.hexlify(os.urandom(20)).decode()

@frappe.whitelist()
def get_chat_id_button(telegram_token, telegram_settings):
	telegram_token_bot = frappe.db.get_value('Telegram Settings', telegram_settings,'telegram_token')
	bot = telegram.Bot(token = telegram_token_bot)
	updates = bot.get_updates(limit=100)
	for u in updates:
		message = u.message.text
		chat_id = u.message.chat_id
		# frappe.msgprint(str(message) + " >>>>>> "+ str(chat_id)) 
		if telegram_token == message:
			return chat_id
	