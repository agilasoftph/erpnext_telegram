# -*- coding: utf-8 -*-
# Copyright (c) 2019, Youssef Restom and contributors
# For license information, please see license.txt
"""Restricted evaluation of notification conditions.

Conditions are stored by users who may not have write access to the target
DocType, so they must never reach Python ``eval`` with the live document.
They are interpreted here from the syntax tree, and the only operations are
reading a field value, comparing plain values, boolean logic, literals and
``nowdate()``. Any other call or attribute access is refused.
"""
from __future__ import unicode_literals

import ast
import datetime
import operator
from decimal import Decimal

import frappe
from frappe import _
from frappe.utils import nowdate
from six import string_types, integer_types

_CONSTANT_NODES = tuple(
	getattr(ast, name) for name in ("Constant", "Str", "Num", "NameConstant") if hasattr(ast, name)
)

_NAMED_CONSTANTS = {"True": True, "False": False, "None": None}

_COMPARE_OPS = {
	ast.Eq: operator.eq,
	ast.NotEq: operator.ne,
	ast.Lt: operator.lt,
	ast.LtE: operator.le,
	ast.Gt: operator.gt,
	ast.GtE: operator.ge,
	ast.Is: operator.is_,
	ast.IsNot: operator.is_not,
	ast.In: lambda left, right: left in right,
	ast.NotIn: lambda left, right: left not in right,
}

_PLAIN_TYPES = string_types + integer_types + (
	float,
	bool,
	Decimal,
	datetime.date,
	datetime.datetime,
	datetime.time,
	datetime.timedelta,
	type(None),
)

_MAX_CONDITION_LENGTH = 2000


class InvalidCondition(Exception):
	pass


def validate_condition(condition):
	"""Raise a ValidationError unless ``condition`` only reads and compares fields."""
	if not condition:
		return
	try:
		_parse(condition)
	except (InvalidCondition, SyntaxError, ValueError, RuntimeError) as e:
		frappe.throw(_("The Condition '{0}' is invalid: {1}").format(condition, e))


def evaluate_condition(condition, doc):
	"""Return the truth value of ``condition`` for ``doc``.

	The same restricted check as ``validate_condition`` runs first, so a
	condition stored before that check existed is refused here as well.
	"""
	if not condition:
		return True
	tree = _parse(condition)
	return bool(_evaluate(tree.body, _FieldReader(doc)))


def _parse(condition):
	if len(condition) > _MAX_CONDITION_LENGTH:
		raise InvalidCondition(_("Condition is too long"))
	tree = ast.parse(condition.strip(), mode="eval")
	_check(tree.body)
	return tree


def _field_name(node):
	"""Return the field name if ``node`` is ``doc.field`` or ``doc.get("field"[, default])``."""
	if isinstance(node, ast.Attribute):
		if isinstance(node.value, ast.Name) and node.value.id == "doc":
			return _checked_field_name(node.attr)
		return None

	if isinstance(node, ast.Call):
		func = node.func
		if (
			isinstance(func, ast.Attribute)
			and func.attr == "get"
			and isinstance(func.value, ast.Name)
			and func.value.id == "doc"
			and not node.keywords
			and not getattr(node, "starargs", None)
			and not getattr(node, "kwargs", None)
			and 1 <= len(node.args) <= 2
			and all(_is_constant(arg) for arg in node.args)
		):
			fieldname = _constant_value(node.args[0])
			if not isinstance(fieldname, string_types):
				raise InvalidCondition(_("doc.get() needs a field name"))
			return _checked_field_name(fieldname)
	return None


def _checked_field_name(fieldname):
	if not fieldname or fieldname.startswith("_"):
		raise InvalidCondition(_("Field '{0}' cannot be used in a condition").format(fieldname))
	return fieldname


def _is_nowdate_call(node):
	return (
		isinstance(node, ast.Call)
		and isinstance(node.func, ast.Name)
		and node.func.id == "nowdate"
		and not node.args
		and not node.keywords
		and not getattr(node, "starargs", None)
		and not getattr(node, "kwargs", None)
	)


def _is_constant(node):
	if isinstance(node, _CONSTANT_NODES):
		return isinstance(_constant_value(node), _PLAIN_TYPES)
	return isinstance(node, ast.Name) and node.id in _NAMED_CONSTANTS


def _constant_value(node):
	if isinstance(node, ast.Name):
		return _NAMED_CONSTANTS[node.id]
	for attr in ("value", "s", "n"):
		if hasattr(node, attr):
			return getattr(node, attr)
	raise InvalidCondition(_("Unsupported literal"))


def _check(node):
	if _is_constant(node) or _is_nowdate_call(node):
		return
	if _field_name(node) is not None:
		return
	if isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
		for value in node.values:
			_check(value)
		return
	if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.Not, ast.USub, ast.UAdd)):
		_check(node.operand)
		return
	if isinstance(node, ast.Compare):
		if not all(type(op) in _COMPARE_OPS for op in node.ops):
			raise InvalidCondition(_("Unsupported comparison"))
		_check(node.left)
		for comparator in node.comparators:
			_check(comparator)
		return
	if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
		for element in node.elts:
			_check(element)
		return
	raise InvalidCondition(
		_("Only field values, comparisons, and/or/not, literals and nowdate() are allowed")
	)


class _FieldReader(object):
	def __init__(self, doc):
		self._doc = doc

	def read(self, fieldname, default=None):
		value = self._doc.get(fieldname)
		if value is None:
			value = default
		if not isinstance(value, _PLAIN_TYPES):
			raise InvalidCondition(_("Field '{0}' is not a plain value").format(fieldname))
		return value


def _evaluate(node, fields):
	if _is_constant(node):
		return _constant_value(node)
	if _is_nowdate_call(node):
		return nowdate()

	fieldname = _field_name(node)
	if fieldname is not None:
		default = None
		if isinstance(node, ast.Call) and len(node.args) == 2:
			default = _constant_value(node.args[1])
		return fields.read(fieldname, default)

	if isinstance(node, ast.BoolOp):
		if isinstance(node.op, ast.And):
			result = True
			for value in node.values:
				result = _evaluate(value, fields)
				if not result:
					return result
			return result
		if isinstance(node.op, ast.Or):
			result = False
			for value in node.values:
				result = _evaluate(value, fields)
				if result:
					return result
			return result

	if isinstance(node, ast.UnaryOp):
		operand = _evaluate(node.operand, fields)
		if isinstance(node.op, ast.Not):
			return not operand
		if not isinstance(operand, (integer_types, float, Decimal)) or isinstance(operand, bool):
			raise InvalidCondition(_("Sign operators need a number"))
		if isinstance(node.op, ast.USub):
			return -operand
		if isinstance(node.op, ast.UAdd):
			return +operand

	if isinstance(node, ast.Compare):
		left = _evaluate(node.left, fields)
		for op, comparator in zip(node.ops, node.comparators):
			right = _evaluate(comparator, fields)
			if not _COMPARE_OPS[type(op)](left, right):
				return False
			left = right
		return True

	if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
		return tuple(_evaluate(element, fields) for element in node.elts)

	raise InvalidCondition(_("Unsupported expression"))
