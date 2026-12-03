const crypto = require('crypto');

/**
 * Sort and URL-encode parameters according to VNPAY's HMAC-SHA512 signing spec.
 * Spaces are encoded as '+' to match VNPAY's query string format.
 */
function sortAndEncodeParams(obj) {
  const sorted = {};
  const keys = Object.keys(obj)
    .filter((key) => obj[key] !== undefined && obj[key] !== null && obj[key] !== '')
    .sort();

  for (const key of keys) {
    const encodedKey = encodeURIComponent(key);
    const encodedVal = encodeURIComponent(String(obj[key])).replace(/%20/g, '+');
    sorted[encodedKey] = encodedVal;
  }
  return sorted;
}

function buildSignData(sortedEncodedObj) {
  return Object.keys(sortedEncodedObj)
    .map((key) => `${key}=${sortedEncodedObj[key]}`)
    .join('&');
}

/**
 * Format Date to YYYYMMDDHHmmss in Vietnam timezone (UTC+7).
 */
function formatVnpDate(date) {
  const vnTime = new Date(date.getTime() + 7 * 60 * 60 * 1000);
  const pad = (n) => String(n).padStart(2, '0');
  return (
    vnTime.getUTCFullYear() +
    pad(vnTime.getUTCMonth() + 1) +
    pad(vnTime.getUTCDate()) +
    pad(vnTime.getUTCHours()) +
    pad(vnTime.getUTCMinutes()) +
    pad(vnTime.getUTCSeconds())
  );
}

function hmacSha512(secret, data) {
  return crypto
    .createHmac('sha512', secret)
    .update(Buffer.from(data, 'utf-8'))
    .digest('hex');
}

function createPaymentUrl({
  tmnCode,
  hashSecret,
  vnpUrl,
  amount,
  orderId,
  orderInfo,
  ipAddr,
  returnUrl,
  locale = 'vn',
  bankCode = '',
}) {
  const now = new Date();
  const expireDate = new Date(now.getTime() + 15 * 60 * 1000);

  const vnpParams = {
    vnp_Version: '2.1.0',
    vnp_Command: 'pay',
    vnp_TmnCode: tmnCode,
    vnp_Locale: locale,
    vnp_CurrCode: 'VND',
    vnp_TxnRef: orderId,
    vnp_OrderInfo: orderInfo,
    vnp_OrderType: 'other',
    vnp_Amount: Math.round(amount * 100),
    vnp_ReturnUrl: returnUrl,
    vnp_IpAddr: ipAddr,
    vnp_CreateDate: formatVnpDate(now),
    vnp_ExpireDate: formatVnpDate(expireDate),
  };

  if (bankCode) {
    vnpParams.vnp_BankCode = bankCode;
  }

  const sortedParams = sortAndEncodeParams(vnpParams);
  const signData = buildSignData(sortedParams);
  const secureHash = hmacSha512(hashSecret, signData);

  return `${vnpUrl}?${signData}&vnp_SecureHash=${secureHash}`;
}

function verifySignature(query, hashSecret) {
  const vnpParams = { ...query };
  const receivedHash = vnpParams.vnp_SecureHash;
  if (!receivedHash) return false;

  delete vnpParams.vnp_SecureHash;
  delete vnpParams.vnp_SecureHashType;

  const sortedParams = sortAndEncodeParams(vnpParams);
  const signData = buildSignData(sortedParams);
  const expectedHash = hmacSha512(hashSecret, signData);

  const receivedBuf = Buffer.from(String(receivedHash).toLowerCase(), 'utf-8');
  const expectedBuf = Buffer.from(expectedHash.toLowerCase(), 'utf-8');
  if (receivedBuf.length !== expectedBuf.length) return false;

  return crypto.timingSafeEqual(receivedBuf, expectedBuf);
}

module.exports = {
  createPaymentUrl,
  verifySignature,
};
