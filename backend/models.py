from datetime import datetime, date
from flask_sqlalchemy import SQLAlchemy
from decimal import Decimal

db = SQLAlchemy()


class User(db.Model):
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    is_superadmin = db.Column(db.Boolean, default=False)
    is_suspended = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    # Superadmin password recovery
    recovery_email = db.Column(db.String(120), nullable=True)
    reset_code_hash = db.Column(db.String(200), nullable=True)
    reset_code_expiry = db.Column(db.DateTime, nullable=True)
    # Per-user feature permissions (all True by default)
    perm_bill      = db.Column(db.Boolean, default=True, nullable=False, server_default='true')
    perm_items     = db.Column(db.Boolean, default=True, nullable=False, server_default='true')
    perm_customers = db.Column(db.Boolean, default=True, nullable=False, server_default='true')
    perm_suppliers = db.Column(db.Boolean, default=True, nullable=False, server_default='true')
    perm_purchases = db.Column(db.Boolean, default=True, nullable=False, server_default='true')

    def to_dict(self):
        return {'id': self.id, 'username': self.username}


class PasswordResetRequest(db.Model):
    __tablename__ = 'password_reset_requests'

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    status = db.Column(db.String(20), default='pending')  # pending / resolved / dismissed
    requested_at = db.Column(db.DateTime, default=datetime.utcnow)
    resolved_at = db.Column(db.DateTime, nullable=True)


class SystemConfig(db.Model):
    """Global on/off switches controlled by superadmin."""
    __tablename__ = 'system_config'
    key   = db.Column(db.String(80), primary_key=True)
    value = db.Column(db.String(200), nullable=False)


class WhatsAppAgent(db.Model):
    __tablename__ = 'whatsapp_agents'
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), primary_key=True)
    encrypted_key = db.Column(db.Text, nullable=False)
    offset = db.Column(db.BigInteger, default=0, nullable=False)
    handled = db.Column(db.Text, default='[]', nullable=False)
    runner_hash = db.Column(db.String(64), nullable=True)
    ignore_shelf = db.Column(db.Boolean, default=False)
    last_poll = db.Column(db.DateTime, nullable=True)
    last_result = db.Column(db.String(200), nullable=True)
    lease_until = db.Column(db.DateTime, nullable=True)


class WhatsAppConversation(db.Model):
    __tablename__ = 'whatsapp_conversations'
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), primary_key=True)
    recipient = db.Column(db.String(200), primary_key=True)
    state = db.Column(db.Text, default='{}', nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)


class WhatsAppPartyNumber(db.Model):
    __tablename__ = 'whatsapp_party_numbers'
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), primary_key=True)
    kind = db.Column(db.String(10), primary_key=True)
    number = db.Column(db.Integer, primary_key=True)
    entity_id = db.Column(db.Integer, nullable=False)
    __table_args__ = (db.UniqueConstraint('user_id','kind','entity_id',name='uq_whatsapp_party_number'),)


class WhatsAppDraft(db.Model):
    __tablename__ = 'whatsapp_drafts'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    confirmation_id = db.Column(db.String(64), unique=True, nullable=False)
    kind = db.Column(db.String(20), nullable=False)
    payload = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)


class GuestLimit(db.Model):
    __tablename__ = 'guest_limits'

    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(50), nullable=False, index=True)
    invoice_count = db.Column(db.Integer, default=0)
    window_start = db.Column(db.DateTime, default=datetime.utcnow)


class Settings(db.Model):
    __tablename__ = 'settings'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True, index=True)
    shop_name = db.Column(db.String(120), nullable=False)
    address = db.Column(db.Text)
    phone = db.Column(db.String(30))
    whatsapp = db.Column(db.String(30))
    ntn = db.Column(db.String(30))
    default_discount_pct = db.Column(db.Numeric(5, 2), default=0)
    invoice_prefix = db.Column(db.String(10), default='INV')
    admin_password_hash = db.Column(db.String(200))
    admin_reset_requested_at = db.Column(db.DateTime, nullable=True)
    admin_password_is_temp = db.Column(db.Boolean, default=False)
    admin_failed_attempts = db.Column(db.Integer, default=0)
    admin_locked_until = db.Column(db.DateTime, nullable=True)
    groq_api_key = db.Column(db.String(200), nullable=True)
    gemini_api_key = db.Column(db.String(200), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def to_dict(self):
        def _mask(k):
            k = k or ''
            return (k[:8] + '...' + k[-4:]) if len(k) > 12 else ('*' * len(k) if k else '')
        return {
            'id': self.id,
            'shop_name': self.shop_name,
            'address': self.address,
            'phone': self.phone,
            'whatsapp': self.whatsapp,
            'ntn': self.ntn,
            'default_discount_pct': float(self.default_discount_pct or 0),
            'invoice_prefix': self.invoice_prefix,
            'admin_password_set': bool(self.admin_password_hash),
            'setup_completed': bool(self.shop_name and self.address and self.phone and self.whatsapp),
            'groq_key_set': bool(self.groq_api_key),
            'groq_key_masked': _mask(self.groq_api_key),
            'gemini_key_set': bool(self.gemini_api_key),
            'gemini_key_masked': _mask(self.gemini_api_key),
        }


class Category(db.Model):
    __tablename__ = 'categories'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), unique=True, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    items = db.relationship('Item', backref='category', lazy=True)

    def to_dict(self):
        return {'id': self.id, 'name': self.name}


class Item(db.Model):
    __tablename__ = 'items'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True, index=True)  # NULL = global
    is_global = db.Column(db.Boolean, default=False)  # True = admin-added, shared with all
    code = db.Column(db.String(30), nullable=False)
    name = db.Column(db.String(200), nullable=False, index=True)
    category_id = db.Column(db.Integer, db.ForeignKey('categories.id'), nullable=True)
    retail_price = db.Column(db.Numeric(10, 2), nullable=False)
    tp = db.Column(db.Numeric(10, 2), nullable=False)          # Trade Price (retail - 15% by default)
    discount_pct = db.Column(db.Numeric(5, 2), default=0)     # Extra discount on top of TP
    bonus_text = db.Column(db.String(100))                     # e.g. "5+5", "1 free on 10"
    tax_pct = db.Column(db.Numeric(5, 2), default=0)
    rate_source = db.Column(db.String(50))                     # internal note about who quoted the rate (e.g. "waqas")
    vendor = db.Column(db.String(50))                          # business/vendor the item came from (e.g. "dosani")
    vendor_code = db.Column(db.String(100))
    vendor_name = db.Column(db.String(300))
    vendor_list_no = db.Column(db.String(100))
    vendor_discount_pct = db.Column(db.Numeric(5, 2), nullable=True)
    qty = db.Column(db.Numeric(10, 3), default=0)   # Stock quantity
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    __table_args__ = (db.UniqueConstraint('user_id', 'code', name='uq_item_user_code'),)

    def to_dict(self):
        return {
            'id': self.id,
            'user_id': self.user_id,
            'is_global': bool(self.is_global),
            'code': self.vendor_code or self.code,
            'name': self.name,
            'category_id': self.category_id,
            'category': self.category.name if self.category else None,
            'retail_price': float(self.retail_price),
            'tp': float(self.tp),
            'discount_pct': float(self.discount_pct or 0),
            'bonus_text': self.bonus_text or '',
            'tax_pct': float(self.tax_pct or 0),
            'rate_source': self.rate_source or '',
            'vendor': self.vendor or '',
            'vendor_code': self.vendor_code or '',
            'vendor_name': self.vendor_name or '',
            'vendor_list_no': self.vendor_list_no or '',
            'vendor_discount_pct': float(self.vendor_discount_pct) if self.vendor_discount_pct is not None else None,
            'qty': float(self.qty or 0),
            'is_active': self.is_active,
        }

    @staticmethod
    def tp_from_retail(retail_price):
        """Calculate default TP: retail minus 15%"""
        return round(float(retail_price) * 0.85, 2)


class UserIPLog(db.Model):
    """One row per (user, ip_address, calendar_date). Retained for 5 days."""
    __tablename__ = 'user_ip_logs'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    username = db.Column(db.String(80), nullable=False)
    ip_address = db.Column(db.String(50), nullable=False)
    log_date = db.Column(db.Date, nullable=False, index=True)
    first_seen_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_seen_at = db.Column(db.DateTime, default=datetime.utcnow)
    request_count = db.Column(db.Integer, default=1)

    __table_args__ = (
        db.UniqueConstraint('user_id', 'ip_address', 'log_date', name='uq_user_ip_date'),
    )


class UserItemDiscount(db.Model):
    """Per-user discount rates for shared items"""
    __tablename__ = 'user_item_discounts'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    item_id = db.Column(db.Integer, db.ForeignKey('items.id'), nullable=False)
    discount_pct = db.Column(db.Numeric(5, 2), default=0)

    __table_args__ = (db.UniqueConstraint('user_id', 'item_id'),)


class UserItemOverride(db.Model):
    """Per-user overrides for global item fields (TP, retail, tax, bonus).
    NULL means "use the global item's value". Discount is handled separately
    in UserItemDiscount."""
    __tablename__ = 'user_item_overrides'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    item_id = db.Column(db.Integer, db.ForeignKey('items.id'), nullable=False)
    tp = db.Column(db.Numeric(10, 2), nullable=True)
    retail_price = db.Column(db.Numeric(10, 2), nullable=True)
    tax_pct = db.Column(db.Numeric(5, 2), nullable=True)
    bonus_text = db.Column(db.String(100), nullable=True)

    __table_args__ = (db.UniqueConstraint('user_id', 'item_id', name='uq_user_item_override'),)


class Customer(db.Model):
    __tablename__ = 'customers'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True, index=True)
    code = db.Column(db.String(20), index=True)          # unique per user, e.g. CUST-0001
    name = db.Column(db.String(150), nullable=False)
    phone = db.Column(db.String(30))
    whatsapp = db.Column(db.String(30))
    address = db.Column(db.Text)
    credit_limit = db.Column(db.Numeric(10, 2), default=0)
    opening_balance = db.Column(db.Numeric(10, 2), default=0)  # starting balance before any invoices
    balance = db.Column(db.Numeric(10, 2), default=0)   # positive = customer owes you
    notes = db.Column(db.Text)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    invoices = db.relationship('Invoice', backref='customer', lazy=True)

    def to_dict(self):
        return {
            'id': self.id,
            'code': self.code or '',
            'name': self.name,
            'phone': self.phone or '',
            'whatsapp': self.whatsapp or '',
            'address': self.address or '',
            'credit_limit': float(self.credit_limit or 0),
            'opening_balance': float(self.opening_balance or 0),
            'balance': float(self.balance or 0),
            'notes': self.notes or '',
            'is_active': self.is_active,
        }


class Supplier(db.Model):
    __tablename__ = 'suppliers'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True, index=True)
    code = db.Column(db.String(20), index=True)          # unique per user, e.g. SUPP-0001
    name = db.Column(db.String(150), nullable=False)
    phone = db.Column(db.String(30))
    address = db.Column(db.Text)
    notes = db.Column(db.Text)
    opening_balance = db.Column(db.Numeric(10, 2), default=0)  # starting balance before any purchases
    balance = db.Column(db.Numeric(10, 2), default=0)  # positive = you owe supplier
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            'id': self.id,
            'code': self.code or '',
            'name': self.name,
            'phone': self.phone or '',
            'address': self.address or '',
            'notes': self.notes or '',
            'opening_balance': float(self.opening_balance or 0),
            'balance': float(self.balance or 0),
        }


class Purchase(db.Model):
    __tablename__ = 'purchases'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True, index=True)
    purchase_number = db.Column(db.String(30), unique=True, nullable=False)
    supplier_id = db.Column(db.Integer, db.ForeignKey('suppliers.id'), nullable=True)
    supplier_name = db.Column(db.String(150), default='Counter')
    purchase_date = db.Column(db.Date, nullable=False, default=date.today)
    total_cost = db.Column(db.Numeric(10, 2), default=0)
    source_invoice_id = db.Column(db.Integer, nullable=True, index=True)
    source_invoice_number = db.Column(db.String(30), nullable=True)
    source_invoice_vendor = db.Column(db.String(150), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    lines = db.relationship('PurchaseLine', backref='purchase', lazy=True, cascade='all, delete-orphan')

    def to_dict(self):
        return {
            'id': self.id,
            'purchase_number': self.purchase_number,
            'supplier_id': self.supplier_id,
            'supplier_name': self.supplier_name,
            'purchase_date': self.purchase_date.isoformat(),
            'total_cost': float(self.total_cost or 0),
            'source_invoice_id': self.source_invoice_id,
            'source_invoice_number': self.source_invoice_number or '',
            'source_invoice_vendor': self.source_invoice_vendor or '',
            'lines': [l.to_dict() for l in self.lines],
        }


class PurchaseLine(db.Model):
    __tablename__ = 'purchase_lines'

    id = db.Column(db.Integer, primary_key=True)
    purchase_id = db.Column(db.Integer, db.ForeignKey('purchases.id'), nullable=False)
    item_id = db.Column(db.Integer, db.ForeignKey('items.id'), nullable=True)
    item_name = db.Column(db.String(200), nullable=False)
    qty = db.Column(db.Numeric(10, 3), nullable=False)
    tp = db.Column(db.Numeric(10, 2), default=0)
    retail = db.Column(db.Numeric(10, 2), default=0)
    disc_pct = db.Column(db.Numeric(5, 2), default=0)
    tax = db.Column(db.Numeric(10, 2), default=0)
    line_total = db.Column(db.Numeric(10, 2), default=0)

    def to_dict(self):
        item = Item.query.get(self.item_id) if self.item_id else None
        return {
            'item_id': self.item_id,
            'item_name': self.item_name,
            'qty': float(self.qty),
            'tp': float(self.tp or 0),
            'retail': float(self.retail or 0),
            'disc_pct': float(self.disc_pct or 0),
            'tax': float(self.tax or 0),
            'line_total': float(self.line_total or 0),
            'current_stock': float(item.qty or 0) if item else None,
        }


class Invoice(db.Model):
    __tablename__ = 'invoices'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True, index=True)
    invoice_number = db.Column(db.String(30), unique=True, nullable=False)
    customer_id = db.Column(db.Integer, db.ForeignKey('customers.id'), nullable=True)
    customer_name_snap = db.Column(db.String(150))   # stored at invoice time
    customer_phone_snap = db.Column(db.String(30))    # phone used at billing time
    invoice_date = db.Column(db.Date, nullable=False, default=date.today)
    status = db.Column(db.String(20), default='draft')   # draft / posted / cancelled
    previous_balance = db.Column(db.Numeric(10, 2), default=0)  # customer balance before this invoice
    amount_paid = db.Column(db.Numeric(10, 2), default=0)       # cash received at billing time
    subtotal = db.Column(db.Numeric(10, 2), default=0)
    discount_amount = db.Column(db.Numeric(10, 2), default=0)
    tax_amount = db.Column(db.Numeric(10, 2), default=0)
    total = db.Column(db.Numeric(10, 2), default=0)
    notes = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    lines = db.relationship('InvoiceLine', backref='invoice', lazy=True,
                            cascade='all, delete-orphan')

    def recalculate_totals(self):
        """Recalculate and store subtotal, tax, and total from lines.
        tax_pct stores a fixed Rs. amount per unit (not a percentage)."""
        subtotal = sum(float(line.line_net) for line in self.lines)
        tax = sum(float(line.qty) * float(line.tax_pct or 0) for line in self.lines)
        self.subtotal = round(subtotal, 2)
        self.tax_amount = round(tax, 2)
        self.total = round(subtotal + tax - float(self.discount_amount or 0), 2)

    def to_dict(self):
        return {
            'id': self.id,
            'invoice_number': self.invoice_number,
            'customer_id': self.customer_id,
            'customer_name': self.customer_name_snap or 'Walk-in',
            'customer_phone_snap': self.customer_phone_snap or '',
            'invoice_date': self.invoice_date.isoformat(),
            'status': self.status,
            'previous_balance': float(self.previous_balance or 0),
            'subtotal': float(self.subtotal or 0),
            'discount_amount': float(self.discount_amount or 0),
            'tax_amount': float(self.tax_amount or 0),
            'total': float(self.total or 0),
            'notes': self.notes or '',
            'amount_paid': float(self.amount_paid or 0),
            'lines': [line.to_dict() for line in self.lines],
        }


class InvoiceLine(db.Model):
    __tablename__ = 'invoice_lines'

    id = db.Column(db.Integer, primary_key=True)
    invoice_id = db.Column(db.Integer, db.ForeignKey('invoices.id'), nullable=False)
    item_id = db.Column(db.Integer, db.ForeignKey('items.id'), nullable=True)

    # Snapshots — preserve values at time of invoicing
    item_name = db.Column(db.String(200), nullable=False)
    item_code = db.Column(db.String(30))
    qty = db.Column(db.Numeric(10, 3), nullable=False)
    tp = db.Column(db.Numeric(10, 2), nullable=False)
    discount_pct = db.Column(db.Numeric(5, 2), default=0)
    bonus_text = db.Column(db.String(100))
    tax_pct = db.Column(db.Numeric(5, 2), default=0)
    rate_source = db.Column(db.String(50))   # snapshot of who quoted the rate
    vendor = db.Column(db.String(50))        # snapshot of the vendor the item came from
    vendor_code = db.Column(db.String(100))
    vendor_name = db.Column(db.String(300))
    vendor_list_no = db.Column(db.String(100))
    vendor_discount_pct = db.Column(db.Numeric(5, 2), nullable=True)
    line_net = db.Column(db.Numeric(10, 2), nullable=False)

    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def calculate_line_net(self):
        """qty × tp × (1 - disc%) — call this before saving."""
        gross = float(self.qty) * float(self.tp)
        disc = gross * float(self.discount_pct or 0) / 100
        self.line_net = round(gross - disc, 2)

    def to_dict(self):
        return {
            'id': self.id,
            'item_id': self.item_id,
            'item_name': self.item_name,
            'item_code': self.item_code or '',
            'qty': float(self.qty),
            'tp': float(self.tp),
            'discount_pct': float(self.discount_pct or 0),
            'bonus_text': self.bonus_text or '',
            'tax_pct': float(self.tax_pct or 0),
            'rate_source': self.rate_source or '',
            'vendor': self.vendor or '',
            'vendor_code': self.vendor_code or '',
            'vendor_name': self.vendor_name or '',
            'vendor_list_no': self.vendor_list_no or '',
            'vendor_discount_pct': float(self.vendor_discount_pct) if self.vendor_discount_pct is not None else None,
            'line_net': float(self.line_net),
        }


class CustomerPayment(db.Model):
    __tablename__ = 'customer_payments'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True, index=True)
    customer_id = db.Column(db.Integer, db.ForeignKey('customers.id'), nullable=True)  # NULL = walk-in or billing-name
    billing_name = db.Column(db.String(150), nullable=True)  # name from invoice when no customer record exists
    amount = db.Column(db.Numeric(10, 2), nullable=False)
    payment_date = db.Column(db.Date, nullable=False, default=date.today)
    notes = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    customer = db.relationship('Customer', backref='payments', lazy=True)

    def to_dict(self):
        if self.customer:
            name = self.customer.name
        elif self.billing_name:
            name = self.billing_name
        else:
            name = 'Walk-in'
        return {
            'id': self.id,
            'customer_id': self.customer_id,
            'billing_name': self.billing_name or '',
            'customer_name': name,
            'amount': float(self.amount),
            'payment_date': self.payment_date.isoformat(),
            'notes': self.notes or '',
            'created_at': self.created_at.isoformat(),
        }


class SupplierPayment(db.Model):
    __tablename__ = 'supplier_payments'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True, index=True)
    supplier_id = db.Column(db.Integer, db.ForeignKey('suppliers.id'), nullable=True)  # NULL = billing-name supplier
    billing_name = db.Column(db.String(150), nullable=True)  # supplier name from purchase when no supplier record
    amount = db.Column(db.Numeric(10, 2), nullable=False)
    payment_date = db.Column(db.Date, nullable=False, default=date.today)
    notes = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    supplier = db.relationship('Supplier', backref='payments', lazy=True)

    def to_dict(self):
        if self.supplier:
            name = self.supplier.name
        elif self.billing_name:
            name = self.billing_name
        else:
            name = 'Unknown'
        return {
            'id': self.id,
            'supplier_id': self.supplier_id,
            'billing_name': self.billing_name or '',
            'supplier_name': name,
            'amount': float(self.amount),
            'payment_date': self.payment_date.isoformat(),
            'notes': self.notes or '',
            'created_at': self.created_at.isoformat(),
        }


class InventoryUpload(db.Model):
    __tablename__ = 'inventory_uploads'

    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), primary_key=True)
    upload_id = db.Column(db.String(36), primary_key=True)
    filename = db.Column(db.String(200), nullable=False)
    vendor = db.Column(db.String(200), nullable=False)
    size = db.Column(db.Integer, nullable=False)
    digest = db.Column(db.String(64), nullable=False)
    data = db.Column(db.LargeBinary, nullable=False)
    result = db.Column(db.JSON(none_as_null=True))
    expires_at = db.Column(db.DateTime, nullable=False, index=True)


class MobileSyncOperation(db.Model):
    """Idempotency and audit ledger for operations created on an offline device."""
    __tablename__ = 'mobile_sync_operations'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'),
                        nullable=False, index=True)
    device_id = db.Column(db.String(64), nullable=False)
    operation_id = db.Column(db.String(64), nullable=False)
    device_sequence = db.Column(db.Integer, nullable=False)
    operation_type = db.Column(db.String(30), nullable=False)
    payload_hash = db.Column(db.String(64), nullable=False)
    payload = db.Column(db.JSON(none_as_null=True), nullable=False)
    event_at = db.Column(db.DateTime, nullable=False)
    received_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    committed_at = db.Column(db.DateTime, nullable=True)
    status = db.Column(db.String(20), nullable=False, default='received')
    invoice_id = db.Column(db.Integer, db.ForeignKey('invoices.id'), nullable=True)
    result = db.Column(db.JSON(none_as_null=True), nullable=True)
    conflict = db.Column(db.JSON(none_as_null=True), nullable=True)

    __table_args__ = (
        db.UniqueConstraint('user_id', 'operation_id', name='uq_mobile_sync_user_operation'),
        db.UniqueConstraint('user_id', 'device_id', 'device_sequence',
                            name='uq_mobile_sync_device_sequence'),
        db.Index('ix_mobile_sync_user_status', 'user_id', 'status'),
    )
