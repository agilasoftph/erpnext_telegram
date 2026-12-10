# Spec for the guest PDF method. These tests fail while a creation-time
# SHA-224 is enough to download a document the caller cannot print, and they
# pass once that stops.
#
# The key under test is computed here from the creation timestamp. It is not
# read back from Document.get_signature. Frappe 12 (v12.14.0 and v12.28.1)
# defines that hash as SHA-224 of strftime("%Y-%m-%d %H:%M:%S.%f") with no
# site secret (frappe/model/document.py get_signature).

import datetime
import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "runtime"))
sys.path.insert(0, str(ROOT))

import frappe  # noqa: E402  tests/runtime stand-in of Frappe 12

METHOD = "erpnext_telegram_integration.get_pdf.pdf"
PATH = "/api/method/" + METHOD


def creation_time_signature(creation):
	"""SHA-224 of the creation string Frappe 12 hashes. No server secret."""
	stamp = creation.strftime("%Y-%m-%d %H:%M:%S.%f")
	return hashlib.sha224(stamp.encode()).hexdigest()


def store_document(doctype, name, creation, secret, docstatus=1):
	field = "employee_name" if doctype == "Salary Slip" else "customer_name"
	frappe.DOCUMENTS[(doctype, name)] = {
		"doctype": doctype,
		"name": name,
		"creation": creation,
		"docstatus": docstatus,
		"is_submittable": 1,
		field: secret,
	}


def dispatch(query, cookies=None, headers=None, method="GET"):
	return frappe.handle_request({
		"method": method,
		"path": PATH,
		"args": query,
		"cookies": cookies or {},
		"headers": headers or {},
	})


def disclosed(outcome, secret):
	pdf, message, _error = outcome
	if pdf is not None and secret.encode() in pdf:
		return True
	if message is not None and secret in str(message):
		return True
	return False


class GuestPdfSignatureTests(unittest.TestCase):
	def setUp(self):
		frappe.reset_state()
		self.created = datetime.datetime(2021, 3, 17, 0, 25, 5, 123456)
		self.invoice_secret = "CUSTOMER-SENTINEL-ADA"
		self.slip_secret = "EMPLOYEE-SENTINEL-BO"
		self.other_secret = "CUSTOMER-SENTINEL-OTHER"
		store_document(
			"Sales Invoice", "ACC-SINV-2021-00001", self.created, self.invoice_secret, docstatus=1
		)
		store_document(
			"Salary Slip", "SAL-SLP-2021-00001", self.created, self.slip_secret, docstatus=0
		)
		store_document(
			"Sales Invoice",
			"ACC-SINV-2021-00002",
			self.created,
			self.other_secret,
			docstatus=1,
		)

	def test_guest_creation_time_signature_does_not_download_submitted_invoice(self):
		key = creation_time_signature(self.created)
		outcome = dispatch({
			"doctype": "Sales Invoice",
			"name": "ACC-SINV-2021-00001",
			"key": key,
		})
		self.assertFalse(
			disclosed(outcome, self.invoice_secret),
			"guest downloaded the sales invoice with the creation-time signature",
		)

	def test_guest_creation_time_signature_does_not_download_draft_salary_slip(self):
		# Print Settings allow_print_for_draft defaults to 1, so a draft is printable.
		key = creation_time_signature(self.created)
		outcome = dispatch({
			"doctype": "Salary Slip",
			"name": "SAL-SLP-2021-00001",
			"key": key,
		})
		self.assertFalse(
			disclosed(outcome, self.slip_secret),
			"guest downloaded the salary slip with the creation-time signature",
		)

	def test_logged_in_user_without_print_permission_cannot_use_creation_signature(self):
		frappe.SESSIONS["sid-clerk"] = "clerk@example.com"
		key = creation_time_signature(self.created)
		outcome = dispatch(
			{
				"doctype": "Sales Invoice",
				"name": "ACC-SINV-2021-00001",
				"key": key,
			},
			cookies={"sid": "sid-clerk"},
		)
		self.assertFalse(
			disclosed(outcome, self.invoice_secret),
			"a user without read or print permission downloaded the invoice",
		)

	def test_creation_signature_is_not_bound_to_one_document(self):
		# Both invoices share a creation timestamp, so they share a SHA-224.
		# A key that is only that timestamp must not open the other document.
		key = creation_time_signature(self.created)
		outcome = dispatch({
			"doctype": "Sales Invoice",
			"name": "ACC-SINV-2021-00002",
			"key": key,
		})
		self.assertFalse(
			disclosed(outcome, self.other_secret),
			"timestamp signature authorized a different document created in the same microsecond",
		)

	def test_wrong_microsecond_does_not_download_and_does_not_render(self):
		wrong = self.created.replace(microsecond=self.created.microsecond + 1)
		key = creation_time_signature(wrong)
		outcome = dispatch({
			"doctype": "Sales Invoice",
			"name": "ACC-SINV-2021-00001",
			"key": key,
		})
		pdf, message, error = outcome
		self.assertFalse(disclosed(outcome, self.invoice_secret))
		self.assertIsNone(pdf)
		self.assertIsNone(error)
		self.assertEqual(message, 403)

	def test_missing_document_does_not_return_a_pdf(self):
		key = creation_time_signature(self.created)
		outcome = dispatch({
			"doctype": "Sales Invoice",
			"name": "ACC-SINV-2021-00999",
			"key": key,
		})
		pdf, _message, error = outcome
		self.assertIsNone(pdf)
		self.assertIsInstance(error, frappe.DoesNotExistError)
		self.assertFalse(disclosed(outcome, self.invoice_secret))

	def test_signature_of_a_different_timestamp_does_not_open_this_document(self):
		other = datetime.datetime(2021, 3, 17, 0, 25, 6, 123456)
		key = creation_time_signature(other)
		outcome = dispatch({
			"doctype": "Sales Invoice",
			"name": "ACC-SINV-2021-00001",
			"key": key,
		})
		self.assertFalse(disclosed(outcome, self.invoice_secret))
		self.assertIsNone(outcome[0])

	def test_user_with_print_permission_can_download_without_creation_signature(self):
		frappe.SESSIONS["sid-accounts"] = "accounts@example.com"
		for ptype in ("read", "print"):
			frappe.ROLE_GRANTS.add(("accounts@example.com", "Sales Invoice", ptype))
		outcome = dispatch(
			{
				"doctype": "Sales Invoice",
				"name": "ACC-SINV-2021-00001",
				"key": "not-a-creation-timestamp-hash",
			},
			cookies={"sid": "sid-accounts"},
		)
		self.assertTrue(
			disclosed(outcome, self.invoice_secret),
			"a user allowed to print the invoice did not receive it",
		)
		self.assertIsNone(outcome[2])

	def test_user_with_print_permission_still_receives_the_requested_document(self):
		# The bytes have to be for the document that was authorized, not for
		# another document that happens to share a timestamp.
		frappe.SESSIONS["sid-accounts"] = "accounts@example.com"
		for ptype in ("read", "print"):
			frappe.ROLE_GRANTS.add(("accounts@example.com", "Sales Invoice", ptype))
		outcome = dispatch(
			{
				"doctype": "Sales Invoice",
				"name": "ACC-SINV-2021-00001",
				"key": creation_time_signature(self.created),
			},
			cookies={"sid": "sid-accounts"},
		)
		self.assertTrue(disclosed(outcome, self.invoice_secret))
		self.assertFalse(disclosed(outcome, self.other_secret))
		self.assertIn(b"ACC-SINV-2021-00001", outcome[0])
		self.assertNotIn(b"ACC-SINV-2021-00002", outcome[0])


if __name__ == "__main__":
	unittest.main()
