require('dotenv').config();
const express = require('express');
const cors = require('cors');
const { createPaymentUrl, verifySignature } = require('./vnpay');

const app = express();
app.use(cors());
app.use(express.json());

const PORT = process.env.PORT || 3000;
const VNP_TMN_CODE = process.env.VNP_TMN_CODE;
const VNP_HASH_SECRET = process.env.VNP_HASH_SECRET;
const VNP_URL = process.env.VNP_URL || 'https://sandbox.vnpayment.vn/paymentv2/vpcpay.html';
const DEFAULT_RETURN_URL = process.env.VNP_RETURN_URL || 'myapp://vnpay-return';

// In-memory order store for dev testing (replace with a database in production)
const orders = new Map();

function getClientIp(req) {
  const forwarded = req.headers['x-forwarded-for'];
  const rawIp = forwarded ? String(forwarded).split(',')[0].trim() : req.socket.remoteAddress;
  if (!rawIp || rawIp === '::1' || rawIp === '::ffff:127.0.0.1') {
    return '127.0.0.1';
  }
  return rawIp.replace('::ffff:', '');
}

app.get('/health', (_req, res) => {
  const configured =
    Boolean(VNP_TMN_CODE && VNP_TMN_CODE !== 'YOUR_TMN_CODE') &&
    Boolean(VNP_HASH_SECRET && VNP_HASH_SECRET !== 'YOUR_HASH_SECRET');

  res.json({
    ok: true,
    vnpayConfigured: configured,
    vnpUrl: VNP_URL,
  });
});

/**
 * Android calls this endpoint to get the paymentUrl to open in Chrome Custom Tabs.
 * Body: { amount: 50000, orderInfo?: "Order payment", returnUrl?: "myapp://vnpay-return", bankCode?: "NCB" }
 */
app.post('/api/payments/create', (req, res) => {
  if (!VNP_TMN_CODE || !VNP_HASH_SECRET || VNP_TMN_CODE === 'YOUR_TMN_CODE') {
    return res.status(500).json({
      error: 'Chưa cấu hình VNP_TMN_CODE hoặc VNP_HASH_SECRET trong file .env',
    });
  }

  const amount = Number(req.body.amount);
  if (!Number.isFinite(amount) || amount < 5000) {
    return res.status(400).json({
      error: 'amount phải là số hợp lệ và tối thiểu 5000 VND',
    });
  }

  const orderId = String(req.body.orderId || `ORD${Date.now()}`);
  const orderInfo = String(req.body.orderInfo || `Thanh toan don hang ${orderId}`);
  const returnUrl = String(req.body.returnUrl || DEFAULT_RETURN_URL);
  const locale = req.body.locale === 'en' ? 'en' : 'vn';
  const bankCode = req.body.bankCode ? String(req.body.bankCode) : '';

  orders.set(orderId, {
    orderId,
    amount,
    orderInfo,
    status: 'PENDING',
    createdAt: new Date().toISOString(),
  });

  const paymentUrl = createPaymentUrl({
    tmnCode: VNP_TMN_CODE,
    hashSecret: VNP_HASH_SECRET,
    vnpUrl: VNP_URL,
    amount,
    orderId,
    orderInfo,
    ipAddr: getClientIp(req),
    returnUrl,
    locale,
    bankCode,
  });

  return res.json({
    orderId,
    amount,
    paymentUrl,
  });
});

/**
 * IPN webhook called by VNPAY server to confirm payment result (required to finalize orders safely).
 * Configure this URL in VNPAY Sandbox Merchant Portal (use ngrok when running locally).
 */
app.get('/api/payments/vnpay-ipn', (req, res) => {
  const isValid = verifySignature(req.query, VNP_HASH_SECRET);
  if (!isValid) {
    return res.status(200).json({ RspCode: '97', Message: 'Invalid signature' });
  }

  const orderId = String(req.query.vnp_TxnRef || '');
  const vnpAmount = Number(req.query.vnp_Amount || 0) / 100;
  const responseCode = String(req.query.vnp_ResponseCode || '');
  const transactionStatus = String(req.query.vnp_TransactionStatus || '');

  const order = orders.get(orderId);
  if (!order) {
    return res.status(200).json({ RspCode: '01', Message: 'Order not found' });
  }

  if (order.amount !== vnpAmount) {
    return res.status(200).json({ RspCode: '04', Message: 'Invalid amount' });
  }

  if (order.status !== 'PENDING') {
    return res.status(200).json({ RspCode: '02', Message: 'Order already confirmed' });
  }

  if (responseCode === '00' && transactionStatus === '00') {
    order.status = 'PAID';
  } else {
    order.status = 'FAILED';
  }

  order.vnpTransactionNo = req.query.vnp_TransactionNo || null;
  order.vnpResponseCode = responseCode;
  order.updatedAt = new Date().toISOString();

  return res.status(200).json({ RspCode: '00', Message: 'Confirm Success' });
});

/**
 * Fallback return endpoint if VNPAY redirects to HTTP before further handling.
 * With a Deep Link (myapp://vnpay-return), VNPAY redirects directly back to the Android app.
 */
app.get('/api/payments/vnpay-return', (req, res) => {
  const isValid = verifySignature(req.query, VNP_HASH_SECRET);
  return res.json({
    validSignature: isValid,
    orderId: req.query.vnp_TxnRef || null,
    responseCode: req.query.vnp_ResponseCode || null,
    transactionNo: req.query.vnp_TransactionNo || null,
  });
});

/**
 * Android calls this endpoint after returning via Deep Link to fetch the verified order status from Backend.
 */
app.get('/api/payments/orders/:orderId', (req, res) => {
  const order = orders.get(req.params.orderId);
  if (!order) {
    return res.status(404).json({ error: 'Không tìm thấy đơn hàng' });
  }
  return res.json(order);
});

app.listen(PORT, () => {
  console.log(`VNPAY Backend listening on http://localhost:${PORT}`);
});
