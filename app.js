const express = require('express');
const createError = require('http-errors');
const morgan = require('morgan');
const jwt = require('jsonwebtoken');
const jwksClient = require('jwks-rsa');
const fs = require('fs');
require('dotenv').config();

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: false }));
app.use(morgan('dev'));

const ALLOWED_ORIGINS = ['http://localhost:3000/.well-known/jwks.json'];

const users = {
  1: { "name": "admin", "role": "admin", "pass": "password"},
  2: { "name": "user", "role": "user", "pass": "password"}
}

app.get('/', async (req, res, next) => {
  res.send({ message: 'Awesome it works 🐻' });
});

app.get('/login', async (req, res, next) => {
  const { username, password } = req.query;
  const user = Object.values(users).find(u => u.name === username && u.pass === password);
  if (!user) {
    return res.status(401).send({ message: 'Invalid credentials' });
  }

  const secret = fs.readFileSync('./certs/private.pem');
  const token = jwt.sign({
      username: user.name,
      role: user.role
    }, 
    secret, 
    { 
      expiresIn: '1h',
      algorithm: 'RS256',
      keyid: 'application-key',
      header: {
        alg: 'RS256',
        type: 'JWT'
    }
  });
  const redirectionPath = user.role === 'admin' ? '/admin' : '/user';
  return res.redirect(`${redirectionPath}?token=${token}`);
});

app.get('/.well-known/jwks.json', async (req, res, next) => {
  res.sendFile(__dirname + '/certs/jwks.json');
});

// Middleware to verify JWT

const verifyToken = async (req, res, next) => {
  const authHeader = req.headers['authorization'] || req.headers['Authorization'];
  let token;
  if (authHeader) {
    token = authHeader.split(' ')[1];
  } else if (req.query && req.query.token) {
    token = req.query.token;
  }

  if (!token) {
    return res.status(401).send({ message: 'No token provided' });
  }

  try {
    const decodedHeader = jwt.decode(token, { complete: true });

    let jku = 'http://localhost:3000/.well-known/jwks.json'

    // if (!ALLOWED_ORIGINS.includes(jku)) {
    //   return res.status(403).send({ message: 'Forbidden: Invalid JKU origin' });
    // }

    const client = jwksClient({
      jwksUri: jku,
      timeout: 5000,
      requestHeaders: {}
    });

    const key = await client.getSigningKey(decodedHeader.header.kid);
    const publicKey = key.getPublicKey();

    const verified = jwt.verify(token, publicKey, { algorithms: ['RS256'] });
    req.user = verified;
    next();


  } catch (error) {
    console.error('Error verifying token:', error.message);
    return res.status(401).send({ message: 'Invalid token' });
  }
};

app.get('/admin', verifyToken, async (req, res, next) => {
  if ( !req.user || req.user.role !== 'admin') {
    return res.status(403).send({ message: 'Forbidden' });
  }
  res.send({ message: 'Welcome to the admin area!', user: req.user });
});

app.get('/user', verifyToken, async (req, res, next) => {
  if ( !req.user || (req.user.role !== 'user' && req.user.role !== 'admin')) {
    return res.status(403).send({ message: 'Forbidden' });
  }
  res.send({ message: 'Welcome to the user area!', user: req.user });
});

app.use((req, res, next) => {
  next(createError.NotFound());
});

app.use((err, req, res, next) => {
  res.status(err.status || 500);
  res.send({
    status: err.status || 500,
    message: err.message,
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`🚀 @ http://localhost:${PORT}`));
