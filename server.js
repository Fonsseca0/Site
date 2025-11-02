const express = require('express');
const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');
const bodyParser = require('body-parser');
const session = require('express-session');


const app = express();
const USERS_DB = path.join(__dirname, 'usuarios.json');

app.use(bodyParser.urlencoded({ extended: false }));
app.use(bodyParser.json());

app.use(session({
  secret: 'uma_senha_secreta_aqui',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 1000*60*60 } // 1h
}));

app.use(express.static(path.join(__dirname, 'public')));

// Funções auxiliares
function lerUsuarios() {
  if (!fs.existsSync(USERS_DB)) return [];
  return JSON.parse(fs.readFileSync(USERS_DB));
}

function salvarUsuarios(usuarios) {
  fs.writeFileSync(USERS_DB, JSON.stringify(usuarios, null, 2));
}

// Login
app.post('/login', async (req, res) => {
  const { username, senha } = req.body;
  const usuarios = lerUsuarios();
  const user = usuarios.find(u => u.username === username);
  if (!user) return res.status(401).send('Usuário ou senha incorretos');

  const ok = await bcrypt.compare(senha, user.senhaHash);
  if (!ok) return res.status(401).send('Usuário ou senha incorretos');

  req.session.user = { id: user.id, username: user.username, role: user.role };
  res.redirect(user.role === 'admin' ? '/admin.html' : '/user.html');
});

// Rota para logout
app.get('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/index.html'));
});

// API para o painel admin
app.get('/api/users', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') return res.status(403).send('Acesso negado');
  const usuarios = lerUsuarios().map(u => ({ id:u.id, username:u.username, role:u.role }));
  res.json(usuarios);
});

app.post('/api/users', async (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') return res.status(403).send('Acesso negado');
  const { username, senha, role } = req.body;
  if (!username || !senha || !role) return res.status(400).send('Dados incompletos');

  const usuarios = lerUsuarios();
  if (usuarios.find(u => u.username === username)) return res.status(400).send('Usuário já existe');

  const senhaHash = await bcrypt.hash(senha, 10);
  usuarios.push({ id: Date.now().toString(), username, senhaHash, role });
  salvarUsuarios(usuarios);
  res.json({ message: 'Usuário criado' });
});

app.put('/api/users/:id', async (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') return res.status(403).send('Acesso negado');
  const { username, senha, role } = req.body;
  const usuarios = lerUsuarios();
  const user = usuarios.find(u => u.id === req.params.id);
  if (!user) return res.status(404).send('Usuário não encontrado');

  if (username) user.username = username;
  if (senha) user.senhaHash = await bcrypt.hash(senha, 10);
  if (role) user.role = role;

  salvarUsuarios(usuarios);
  res.json({ message: 'Usuário atualizado' });
});

app.delete('/api/users/:id', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') return res.status(403).send('Acesso negado');
  let usuarios = lerUsuarios();
  usuarios = usuarios.filter(u => u.id !== req.params.id);
  salvarUsuarios(usuarios);
  res.json({ message: 'Usuário removido' });
});

app.get('/api/logado', (req, res) => {
  if(!req.session.user) return res.status(403).json({error:'Não logado'});
  res.json({ username: req.session.user.username, role: req.session.user.role });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Servidor rodando em http://localhost:${PORT}`));
