const bcrypt = require('bcryptjs');
bcrypt.hash('rodrigs', 10, (err, hash) => {
  if (err) throw err;
  console.log(hash);
});