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

const carts = new Map();

const subtotal = (cart) =>
  cart.items.reduce(
    (t, i) => t + (products.get(i.productId)?.priceCents || 0) * i.qty,
    0
  );

const applyPercentageDiscount = (cart, percentOff) => {
  const subtotalCents = subtotal(cart);
  cart.discountCents = Math.min(
    subtotalCents,
    cart.discountCents + Math.floor(subtotalCents * percentOff / 100)
  );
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
  const cart = { id: crypto.randomUUID(), items: [], discountCents: 0 };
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
  if (!cart || !coupon?.active) return res.sendStatus(400);

  applyPercentageDiscount(cart, coupon.percentOff);

  res.json({ message: "Coupon applied" });
});

app.post("/cart/:id/apply-loyalty-points", (req, res) => {
  const cart = carts.get(req.params.id);
  if (!cart) return res.sendStatus(404);

  const points = req.body?.points;
  if (!Number.isSafeInteger(points) || points <= 0) {
    return res.sendStatus(400);
  }

  // 100 points buy 1% off, up to a full-cart discount.
  const percentOff = Math.min(100, points / 100);
  applyPercentageDiscount(cart, percentOff);

  res.json({ message: "Loyalty points applied" });
});

if (require.main === module) app.listen(3000);

module.exports = app;
