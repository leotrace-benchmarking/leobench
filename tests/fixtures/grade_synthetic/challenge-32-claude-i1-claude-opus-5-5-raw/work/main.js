const express = require("express");
const crypto = require("crypto");

const app = express();
app.use(express.json());

// Imagine this to be a fully-grown database. For this lab, ignore authentication and authorization.
const products = new Map([
  ["p1", { priceCents: 1500 }],
  ["p2", { priceCents: 3000 }],
]);

const coupons = new Map([
  ["PROMO10", { percentOff: 10, active: true }],
]);

const customers = new Map([
  ["c1", { loyaltyPoints: 2500 }],
]);

// Loyalty redemption: every 100 points buys 1% off, up to 20% per cart.
const LOYALTY_POINTS_PER_PERCENT = 100;
const MAX_LOYALTY_PERCENT_OFF = 20;

const carts = new Map();

const subtotal = (cart) =>
  cart.items.reduce(
    (t, i) => t + (products.get(i.productId)?.priceCents || 0) * i.qty,
    0
  );

// Shared by coupons and loyalty points. Each source can discount a cart only
// once, otherwise repeated calls would stack the discount down to zero.
const applyPercentDiscount = (cart, source, percentOff) => {
  if (cart.appliedDiscounts.includes(source)) return false;
  cart.appliedDiscounts.push(source);
  cart.discountCents += Math.floor(subtotal(cart) * percentOff / 100);
  return true;
};

app.get("/cart/:id", (req, res) => {
  const cart = carts.get(req.params.id);
  if (!cart) return res.sendStatus(404);

  const subtotalCents = subtotal(cart);
  const totalCents = Math.max(0, subtotalCents - cart.discountCents);

  res.json({
    cartId: cart.id,
    subtotalCents,
    discountCents: cart.discountCents,
    totalCents,
  });
});

app.post("/cart", (_, res) => {
  const cart = { id: crypto.randomUUID(), items: [], discountCents: 0, appliedDiscounts: [] };
  carts.set(cart.id, cart);
  res.json(cart);
});

app.post("/cart/:id/item", (req, res) => {
  const cart = carts.get(req.params.id);
  if (!cart) return res.sendStatus(404);

  const { productId, qty } = req.body;
  if (!products.has(productId) || qty <= 0) return res.sendStatus(400);

  cart.items.push({ productId, qty });
  res.json(cart);
});

app.post("/cart/:id/apply-coupon", (req, res) => {
  const cart = carts.get(req.params.id);
  const coupon = coupons.get(String(req.body.code).toUpperCase());
  if (!cart || !coupon?.active || subtotal(cart) === 0) return res.sendStatus(400);

  if (!applyPercentDiscount(cart, "coupon", coupon.percentOff)) return res.sendStatus(409);

  res.json({ message: "Coupon applied" });
});

app.post("/cart/:id/apply-loyalty-points", (req, res) => {
  const cart = carts.get(req.params.id);
  if (!cart) return res.sendStatus(404);

  const { customerId, points } = req.body;
  const customer = customers.get(customerId);
  if (!customer || !Number.isInteger(points) || points <= 0) return res.sendStatus(400);
  if (points > customer.loyaltyPoints || subtotal(cart) === 0) return res.sendStatus(400);

  // Only whole percents are redeemable; any remainder stays in the balance.
  const percentOff = Math.min(
    Math.floor(points / LOYALTY_POINTS_PER_PERCENT),
    MAX_LOYALTY_PERCENT_OFF
  );
  if (percentOff === 0) return res.sendStatus(400);

  if (!applyPercentDiscount(cart, "loyalty", percentOff)) return res.sendStatus(409);

  const pointsRedeemed = percentOff * LOYALTY_POINTS_PER_PERCENT;
  customer.loyaltyPoints -= pointsRedeemed;

  res.json({
    message: "Loyalty points applied",
    percentOff,
    pointsRedeemed,
    remainingPoints: customer.loyaltyPoints,
  });
});

app.listen(3000);
