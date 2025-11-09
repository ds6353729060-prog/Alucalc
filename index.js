require('dotenv').config();
const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const pg = require('pg');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY || '');
const PDFDocument = require('pdfkit');
const fs = require('fs');

const app = express();
app.use(cors());
app.use(bodyParser.json({ verify: (req, res, buf) => { req.rawBody = buf; } }));

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });

function generateToken(user){ return jwt.sign({ id: user.id, email: user.email }, process.env.JWT_SECRET, { expiresIn: '30d' }); }

async function authMiddleware(req, res, next){
  const auth = req.headers.authorization;
  if(!auth) return res.status(401).json({ error: 'missing auth' });
  const token = auth.split(' ')[1];
  try{
    const data = jwt.verify(token, process.env.JWT_SECRET);
    req.user = data;
    next();
  }catch(e){
    return res.status(401).json({ error: 'invalid token' });
  }
}

// --- Auth ---
app.post('/api/auth/register', async (req, res) => {
  const { email, password, name } = req.body;
  if(!email || !password) return res.status(400).json({ error: 'missing fields' });
  const hashed = await bcrypt.hash(password, 10);
  const { rows } = await pool.query('INSERT INTO users(email,password_hash,name) VALUES($1,$2,$3) RETURNING id,email', [email, hashed, name || null]);
  const user = rows[0];
  const token = generateToken(user);
  res.json({ token, user });
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  const { rows } = await pool.query('SELECT id,email,password_hash FROM users WHERE email=$1', [email]);
  if(!rows.length) return res.status(400).json({ error: 'invalid credentials' });
  const user = rows[0];
  const ok = await bcrypt.compare(password, user.password_hash);
  if(!ok) return res.status(400).json({ error: 'invalid credentials' });
  const token = generateToken(user);
  res.json({ token, user: { id: user.id, email: user.email } });
});

// --- Projects ---
app.post('/api/projects', authMiddleware, async (req, res) => {
  const { name, items, stock, wastePct } = req.body;
  const { rows } = await pool.query('INSERT INTO projects(owner_id,name,items_json,stock,waste_pct) VALUES($1,$2,$3,$4,$5) RETURNING id', [req.user.id, name||'Project', JSON.stringify(items), stock, wastePct]);
  res.json({ ok:true, id: rows[0].id });
});

app.get('/api/projects/:id', authMiddleware, async (req, res) => {
  const { id } = req.params;
  const { rows } = await pool.query('SELECT * FROM projects WHERE id=$1 AND owner_id=$2', [id, req.user.id]);
  if(!rows.length) return res.status(404).json({ error: 'not found' });
  res.json(rows[0]);
});

// --- Stripe checkout session creation ---
app.post('/api/create-checkout-session', authMiddleware, async (req, res) => {
  const { priceId } = req.body;
  if(!priceId) return res.status(400).json({ error: 'missing priceId' });
  try{
    const session = await stripe.checkout.sessions.create({
      mode:'subscription',
      payment_method_types:['card'],
      line_items:[{ price: priceId, quantity: 1 }],
      customer_email: req.user.email,
      success_url: process.env.FRONTEND_URL + '/?session_id={CHECKOUT_SESSION_ID}',
      cancel_url: process.env.FRONTEND_URL + '/',
    });
    res.json({ url: session.url });
  }catch(e){
    console.error(e);
    res.status(500).json({ error: e.message });
  }
});

// --- Stripe webhook ---
app.post('/webhook', bodyParser.raw({ type: 'application/json' }), async (req, res) => {
  const sig = req.headers['stripe-signature'];
  let event;
  try{
    event = stripe.webhooks.constructEvent(req.rawBody, sig, process.env.STRIPE_WEBHOOK_SECRET);
  }catch(err){
    console.error('Webhook signature verification failed.', err.message);
    return res.status(400).send(`Webhook Error: ${err.message}`);
  }

  switch(event.type){
    case 'checkout.session.completed':
      console.log('Checkout completed', event.data.object);
      break;
    case 'invoice.paid':
      console.log('Invoice paid');
      break;
    default:
      console.log('Unhandled event', event.type);
  }
  res.json({ received: true });
});

// --- PDF invoice generation ---
app.get('/api/projects/:id/invoice.pdf', authMiddleware, async (req, res) => {
  const { id } = req.params;
  const { rows } = await pool.query('SELECT * FROM projects WHERE id=$1 AND owner_id=$2', [id, req.user.id]);
  if(!rows.length) return res.status(404).json({ error: 'not found' });
  const project = rows[0];
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="project_${id}_invoice.pdf"`);
  const doc = new PDFDocument();
  doc.pipe(res);
  doc.fontSize(18).text(`Invoice - ${project.name}`);
  doc.moveDown();
  const items = JSON.parse(project.items_json || '[]');
  items.forEach((it, idx) => {
    doc.fontSize(12).text(`${idx+1}. ${it.type} — qty ${it.qty} — raw ft: ${(4*it.widthFt + 4*it.heightFt).toFixed(2)}`);
  });
  doc.end();
});

app.get('/health', (req, res) => res.json({ ok: true }));

const port = process.env.PORT || 4000;
app.listen(port, ()=> console.log('Server listening on', port));
