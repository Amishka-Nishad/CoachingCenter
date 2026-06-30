// ============================================================
//  ElevateIQ Coaching Center — Node.js Backend
//  Stack: Express.js + MongoDB (Mongoose) + JWT + bcrypt
// ============================================================

const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { body, validationResult } = require('express-validator');
require('dotenv').config();

const app = express();

// ─── Middleware ───────────────────────────────────────────────
app.use(express.json());
app.use(cors({ origin: process.env.FRONTEND_URL || 'http://localhost:3000', credentials: true }));
app.use(helmet());

// Rate limiting
const limiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 100, message: { error: 'Too many requests, please try again later.' } });
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 10, message: { error: 'Too many auth attempts.' } });
app.use('/api/', limiter);
app.use('/api/auth/', authLimiter);

// ─── MongoDB Connection ───────────────────────────────────────
mongoose.connect(process.env.MONGODB_URI || 'mongodb://localhost:27017/elevateiq', {
  useNewUrlParser: true,
  useUnifiedTopology: true,
})
.then(() => console.log('✅ MongoDB connected'))
.catch(err => console.error('❌ MongoDB error:', err));

// ─── Schemas ─────────────────────────────────────────────────
const userSchema = new mongoose.Schema({
  name:       { type: String, required: true, trim: true, minlength: 3, maxlength: 100 },
  email:      { type: String, required: true, unique: true, lowercase: true, trim: true },
  phone:      { type: String, required: true, trim: true },
  course:     { type: String, required: true, enum: ['banking','ssc','railway','defence','teaching','psc','upsc','judiciary'] },
  password:   { type: String, required: true },
  isAdmin:    { type: Boolean, default: false },
  isActive:   { type: Boolean, default: true },
  enrolledOn: { type: Date, default: Date.now },
  lastLogin:  { type: Date },
}, { timestamps: true });

// Pre-save hook: hash password
userSchema.pre('save', async function (next) {
  if (!this.isModified('password')) return next();
  try {
    const salt = await bcrypt.genSalt(12);
    this.password = await bcrypt.hash(this.password, salt);
    next();
  } catch (err) { next(err); }
});

// Instance method: compare password
userSchema.methods.comparePassword = async function (candidate) {
  return bcrypt.compare(candidate, this.password);
};

// Never return password in JSON
userSchema.methods.toJSON = function () {
  const obj = this.toObject();
  delete obj.password;
  return obj;
};

const contactSchema = new mongoose.Schema({
  name:    { type: String, required: true },
  email:   { type: String, required: true },
  phone:   { type: String },
  subject: { type: String, default: 'General' },
  message: { type: String, required: true },
  read:    { type: Boolean, default: false },
}, { timestamps: true });

const User = mongoose.model('User', userSchema);
const Contact = mongoose.model('Contact', contactSchema);

// ─── JWT Helpers ──────────────────────────────────────────────
const JWT_SECRET = process.env.JWT_SECRET || 'elevateiq_super_secret_change_in_prod';
const JWT_EXPIRES = process.env.JWT_EXPIRES || '7d';

function generateToken(userId) {
  return jwt.sign({ id: userId }, JWT_SECRET, { expiresIn: JWT_EXPIRES });
}

function verifyToken(token) {
  return jwt.verify(token, JWT_SECRET);
}

// ─── Auth Middleware ──────────────────────────────────────────
async function requireAuth(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Authentication required.' });
  }
  try {
    const decoded = verifyToken(auth.split(' ')[1]);
    const user = await User.findById(decoded.id);
    if (!user || !user.isActive) return res.status(401).json({ error: 'User not found or deactivated.' });
    req.user = user;
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token.' });
  }
}

function requireAdmin(req, res, next) {
  if (!req.user?.isAdmin) return res.status(403).json({ error: 'Admin access required.' });
  next();
}

// ─── Validation Rules ─────────────────────────────────────────
const signupRules = [
  body('name').trim().isLength({ min: 3, max: 100 }).withMessage('Name must be 3–100 characters.'),
  body('email').isEmail().normalizeEmail().withMessage('Invalid email address.'),
  body('phone').matches(/^[6-9]\d{9}$/).withMessage('Enter a valid 10-digit Indian phone number.'),
  body('course').isIn(['banking','ssc','railway','defence','teaching','psc','upsc','judiciary']).withMessage('Invalid course selection.'),
  body('password').isLength({ min: 8 }).withMessage('Password must be at least 8 characters.')
    .matches(/^(?=.*[A-Za-z])(?=.*\d)/).withMessage('Password must contain letters and numbers.'),
];

const loginRules = [
  body('identifier').notEmpty().withMessage('Email or phone is required.'),
  body('password').notEmpty().withMessage('Password is required.'),
];

const contactRules = [
  body('name').trim().notEmpty().withMessage('Name is required.'),
  body('email').isEmail().normalizeEmail().withMessage('Invalid email.'),
  body('message').trim().isLength({ min: 10 }).withMessage('Message must be at least 10 characters.'),
];

function validate(req, res, next) {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(422).json({ errors: errors.array().map(e => ({ field: e.param, message: e.msg })) });
  }
  next();
}

// ─── Routes ──────────────────────────────────────────────────

// Health check
app.get('/api/health', (req, res) => res.json({ status: 'ok', timestamp: new Date() }));

// ── POST /api/auth/signup ──
app.post('/api/auth/signup', signupRules, validate, async (req, res) => {
  try {
    const { name, email, phone, course, password } = req.body;

    const exists = await User.findOne({ email });
    if (exists) return res.status(409).json({ error: 'Email already registered.' });

    const user = await User.create({ name, email, phone, course, password });
    const token = generateToken(user._id);

    res.status(201).json({
      message: 'Account created successfully.',
      token,
      user: user.toJSON()
    });
  } catch (err) {
    console.error('Signup error:', err);
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

// ── POST /api/auth/login ──
app.post('/api/auth/login', loginRules, validate, async (req, res) => {
  try {
    const { identifier, password } = req.body;

    // Find by email or phone
    const user = await User.findOne({
      $or: [{ email: identifier.toLowerCase() }, { phone: identifier }]
    });

    if (!user) return res.status(401).json({ error: 'Invalid credentials.' });
    if (!user.isActive) return res.status(403).json({ error: 'Account deactivated. Contact support.' });

    const match = await user.comparePassword(password);
    if (!match) return res.status(401).json({ error: 'Invalid credentials.' });

    user.lastLogin = new Date();
    await user.save();

    const token = generateToken(user._id);
    res.json({
      message: 'Login successful.',
      token,
      user: user.toJSON()
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

// ── GET /api/auth/profile ──
app.get('/api/auth/profile', requireAuth, async (req, res) => {
  res.json({ user: req.user.toJSON() });
});

// ── PUT /api/auth/profile ── (update profile)
app.put('/api/auth/profile', requireAuth, [
  body('name').optional().trim().isLength({ min: 3 }).withMessage('Name too short.'),
  body('phone').optional().matches(/^[6-9]\d{9}$/).withMessage('Invalid phone.'),
], validate, async (req, res) => {
  try {
    const { name, phone } = req.body;
    if (name) req.user.name = name;
    if (phone) req.user.phone = phone;
    await req.user.save();
    res.json({ message: 'Profile updated.', user: req.user.toJSON() });
  } catch (err) {
    res.status(500).json({ error: 'Server error.' });
  }
});

// ── POST /api/contact ──
app.post('/api/contact', contactRules, validate, async (req, res) => {
  try {
    const { name, email, phone, subject, message } = req.body;
    const contact = await Contact.create({ name, email, phone, subject, message });
    res.status(201).json({ message: 'Message received. We will contact you soon.', id: contact._id });
  } catch (err) {
    console.error('Contact error:', err);
    res.status(500).json({ error: 'Server error.' });
  }
});

// ─── Admin Routes ─────────────────────────────────────────────

// ── GET /api/admin/students ──
app.get('/api/admin/students', requireAuth, requireAdmin, async (req, res) => {
  try {
    const page = parseInt(req.query.page) || 1;
    const limit = parseInt(req.query.limit) || 20;
    const course = req.query.course;
    const filter = course ? { course } : {};
    const [students, total] = await Promise.all([
      User.find(filter).select('-password').sort({ createdAt: -1 }).skip((page-1)*limit).limit(limit),
      User.countDocuments(filter)
    ]);
    res.json({ students, total, page, pages: Math.ceil(total / limit) });
  } catch (err) {
    res.status(500).json({ error: 'Server error.' });
  }
});

// ── GET /api/admin/messages ──
app.get('/api/admin/messages', requireAuth, requireAdmin, async (req, res) => {
  try {
    const messages = await Contact.find().sort({ createdAt: -1 }).limit(50);
    res.json({ messages });
  } catch (err) {
    res.status(500).json({ error: 'Server error.' });
  }
});

// ── DELETE /api/admin/students/:id ──
app.delete('/api/admin/students/:id', requireAuth, requireAdmin, async (req, res) => {
  try {
    await User.findByIdAndUpdate(req.params.id, { isActive: false });
    res.json({ message: 'Student deactivated.' });
  } catch (err) {
    res.status(500).json({ error: 'Server error.' });
  }
});

// ── GET /api/admin/stats ──
app.get('/api/admin/stats', requireAuth, requireAdmin, async (req, res) => {
  try {
    const [totalStudents, totalMessages, courseBreakdown] = await Promise.all([
      User.countDocuments({ isAdmin: false }),
      Contact.countDocuments(),
      User.aggregate([{ $group: { _id: '$course', count: { $sum: 1 } } }])
    ]);
    res.json({ totalStudents, totalMessages, courseBreakdown });
  } catch (err) {
    res.status(500).json({ error: 'Server error.' });
  }
});

// ─── 404 & Error Handlers ─────────────────────────────────────
app.use((req, res) => res.status(404).json({ error: 'Route not found.' }));
app.use((err, req, res, next) => {
  console.error('Unhandled error:', err);
  res.status(500).json({ error: 'Internal server error.' });
});

// ─── Start Server ─────────────────────────────────────────────
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`\n🚀 ElevateIQ Backend running on port ${PORT}`);
  console.log(`   Health: http://localhost:${PORT}/api/health`);
  console.log(`   Auth:   POST /api/auth/signup | POST /api/auth/login`);
  console.log(`   API:    GET  /api/auth/profile | POST /api/contact`);
  console.log(`   Admin:  GET  /api/admin/students | GET /api/admin/messages\n`);
});

module.exports = app;
