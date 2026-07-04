const express = require('express');
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const session = require('express-session');
const cookieParser = require('cookie-parser');

const app = express();
const port = process.env.PORT || 3000;
const dataDir = path.join(__dirname, 'data');
const usersFile = path.join(dataDir, 'users.json');
const ordersFile = path.join(dataDir, 'orders.json');

const ADMIN_EMAIL = 'admin@onlypuffs.pl';

function ensureDataDir() {
  if (!fs.existsSync(dataDir)) {
    fs.mkdirSync(dataDir, { recursive: true });
  }
  if (!fs.existsSync(usersFile)) {
    fs.writeFileSync(usersFile, JSON.stringify([{
      email: ADMIN_EMAIL,
      passwordHash: bcrypt.hashSync('admin123', 10),
      name: 'admin',
      role: 'admin'
    }]));
  } else {
    const users = readJson(usersFile) || [];
    const adminUser = users.find(u => u.email.toLowerCase() === ADMIN_EMAIL);
    if (adminUser && adminUser.role !== 'admin') {
      adminUser.role = 'admin';
      writeJson(usersFile, users);
    }
  }
  if (!fs.existsSync(ordersFile)) {
    fs.writeFileSync(ordersFile, JSON.stringify([]));
  }
}

function readJson(filePath) {
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8') || 'null');
  } catch (error) {
    return null;
  }
}

function writeJson(filePath, data) {
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2));
}

function getUsers() {
  return readJson(usersFile) || [];
}

function saveUsers(users) {
  writeJson(usersFile, users);
}

function sanitizeUser(user) {
  return {
    email: user.email,
    name: user.name,
    role: user.role,
    phone: user.phone || '',
    address: user.address || '',
    favorites: user.favorites || []
  };
}

ensureDataDir();

app.use(express.json());
app.use(cookieParser());
app.use(session({
  secret: process.env.SESSION_SECRET || 'onlypuffs-secret',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: false,
    maxAge: 24 * 60 * 60 * 1000
  }
}));

app.use(express.static(path.join(__dirname)));

app.post('/api/login', (req, res) => {
  res.set('X-OnlyPuffs-Server', 'OnlyPuffs');
  console.log('/api/login request:', {
    method: req.method,
    contentType: req.headers['content-type'],
    body: req.body
  });
  const { email, password, mode } = req.body || {};
  if (!email || !password) {
    return res.status(400).json({ message: 'Email i hasło są wymagane.' });
  }

  const users = getUsers();
  const normalizedEmail = email.toLowerCase();
  const isAdminEmail = normalizedEmail === ADMIN_EMAIL;
  const user = users.find(u => u.email.toLowerCase() === normalizedEmail);
  const action = mode === 'register' ? 'register' : 'login';

  if (action === 'register') {
    if (user) {
      return res.status(409).json({ message: 'Użytkownik już istnieje. Zaloguj się lub użyj innego emaila.' });
    }
    const newUser = {
      email: normalizedEmail,
      passwordHash: bcrypt.hashSync(password, 10),
      name: email.split('@')[0],
      role: isAdminEmail ? 'admin' : 'customer',
      phone: '',
      address: '',
      favorites: []
    };
    users.push(newUser);
    saveUsers(users);
    req.session.user = sanitizeUser(newUser);
    return res.json({ user: req.session.user });
  }

  if (!user) {
    return res.status(401).json({ message: 'Użytkownik nie istnieje. Zarejestruj się.' });
  }
  if (!bcrypt.compareSync(password, user.passwordHash)) {
    return res.status(401).json({ message: 'Nieprawidłowe hasło.' });
  }
  if (isAdminEmail && user.role !== 'admin') {
    user.role = 'admin';
    saveUsers(users);
  }
  req.session.user = sanitizeUser(user);
  res.json({ user: req.session.user });
});

app.post('/api/logout', (req, res) => {
  req.session.destroy(err => {
    if (err) return res.status(500).json({ message: 'Błąd przy wylogowaniu.' });
    res.clearCookie('connect.sid');
    res.json({ success: true });
  });
});

app.get('/api/user', (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ message: 'Nieautoryzowany.' });
  }
  const users = getUsers();
  const user = users.find(u => u.email.toLowerCase() === req.session.user.email.toLowerCase());
  if (!user) {
    return res.status(404).json({ message: 'Użytkownik nie znaleziony.' });
  }
  res.json(sanitizeUser(user));
});

app.post('/api/account', (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ message: 'Nieautoryzowany.' });
  }
  const { name, phone, address } = req.body || {};
  const users = getUsers();
  const user = users.find(u => u.email.toLowerCase() === req.session.user.email.toLowerCase());
  if (!user) {
    return res.status(404).json({ message: 'Użytkownik nie znaleziony.' });
  }
  user.name = name || user.name;
  user.phone = phone || '';
  user.address = address || '';
  saveUsers(users);
  req.session.user = sanitizeUser(user);
  res.json(sanitizeUser(user));
});

app.get('/api/favorites', (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ message: 'Nieautoryzowany.' });
  }
  const users = getUsers();
  const user = users.find(u => u.email.toLowerCase() === req.session.user.email.toLowerCase());
  if (!user) {
    return res.status(404).json({ message: 'Użytkownik nie znaleziony.' });
  }
  res.json(user.favorites || []);
});

app.post('/api/favorites', (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ message: 'Nieautoryzowany.' });
  }
  const { favorites } = req.body || {};
  if (!Array.isArray(favorites)) {
    return res.status(400).json({ message: 'Nieprawidłowe dane ulubionych.' });
  }
  const users = getUsers();
  const user = users.find(u => u.email.toLowerCase() === req.session.user.email.toLowerCase());
  if (!user) {
    return res.status(404).json({ message: 'Użytkownik nie znaleziony.' });
  }
  user.favorites = favorites;
  saveUsers(users);
  res.json(user.favorites);
});

app.get('/api/orders', (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ message: 'Nieautoryzowany.' });
  }
  const orders = readJson(ordersFile) || [];
  if (req.session.user.role === 'admin') {
    return res.json(orders);
  }
  const userOrders = orders.filter(order => order.customer.email.toLowerCase() === req.session.user.email.toLowerCase());
  res.json(userOrders);
});

app.post('/api/orders', (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ message: 'Nieautoryzowany.' });
  }
  const order = req.body;
  if (!order || !Array.isArray(order.items) || !order.customer) {
    return res.status(400).json({ message: 'Nieprawidłowe dane zamówienia.' });
  }
  const orders = readJson(ordersFile) || [];
  const newOrder = {
    id: orders.length + 1,
    date: new Date().toLocaleString('pl-PL', { dateStyle: 'short', timeStyle: 'short' }),
    total: order.total,
    items: order.items,
    customer: {
      ...order.customer,
      email: req.session.user.email
    }
  };
  orders.unshift(newOrder);
  writeJson(ordersFile, orders);
  res.json({ success: true, order: newOrder });
});

const INPOST_GEO_TOKEN = process.env.INPOST_GEO_TOKEN || '';

function generateInpostLockers() {
  const cities = ['Warszawa', 'Kraków', 'Wrocław', 'Poznań', 'Gdańsk', 'Szczecin', 'Lublin', 'Łódź', 'Katowice', 'Rzeszów', 'Białystok', 'Olsztyn', 'Zielona Góra', 'Gorzów', 'Toruń', 'Bydgoszcz', 'Opole', 'Radom', 'Częstochowa', 'Rybnik'];
  const streetNames = ['Centrum', 'Dworzec', 'Rynek', 'Galeria', 'Park', 'Stacja', 'Nowa', 'Zielona', 'Słoneczna', 'Polna'];
  const lockers = [];
  cities.forEach((city) => {
    for (let i = 1; i <= 1400; i++) {
      const code = `${city.substring(0, 3).toUpperCase()}${String(i).padStart(4, '0')}`;
      const label = `Paczkomat ${code}`;
      const description = `${city} ${streetNames[i % streetNames.length]}`;
      lockers.push({ code: label, city, description });
    }
  });
  return lockers;
}

const inpostLockers = generateInpostLockers();

app.get('/api/inpost/points', (req, res) => {
  const query = (req.query.q || '').trim().toLowerCase();
  const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 120, 1), 500);

  if (INPOST_GEO_TOKEN) {
    // Real InPost GeoWidget proxy is not implemented here.
    // A valid public token should be used with the official widget or the API proxy updated with the provider's endpoint.
  }

  const filtered = query
    ? inpostLockers.filter(locker =>
      locker.code.toLowerCase().includes(query) ||
      locker.city.toLowerCase().includes(query) ||
      locker.description.toLowerCase().includes(query)
    )
    : inpostLockers;

  res.json({
    total: filtered.length,
    points: filtered.slice(0, limit)
  });
});

console.log('Starting OnlyPuffs server from file:', __filename);
console.log('Server current working directory:', process.cwd());
app.listen(port, () => {
  console.log(`OnlyPuffs server running on http://localhost:${port}`);
});
