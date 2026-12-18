// Bootstrap: Legt beim allerersten Start GENAU EIN initiales Admin-Konto an.
// Standard-Erstzugang admin/admin (oder ADMIN_USER/ADMIN_PASSWORD aus der Umgebung);
// bei der ersten Anmeldung muss das Passwort geaendert werden (mustChange).
const bcrypt = require('bcryptjs');

function seed(store) {
  const hasAdmin = store.data.users.some((u) => u.role === 'admin');
  if (!hasAdmin) {
    const username = (process.env.ADMIN_USER || 'admin').trim() || 'admin';
    const password = process.env.ADMIN_PASSWORD || 'admin';
    store.data.users.push({
      id: require('crypto').randomUUID(),
      username,
      passwordHash: bcrypt.hashSync(password, 10),
      role: 'admin',
      mustChange: true,
      createdAt: new Date().toISOString()
    });
    store.save();
    console.log('[bootstrap] Admin-Konto angelegt (Erstzugang, Passwortwechsel bei der ersten Anmeldung). Benutzername: ' + username);
  }
}

function standardZugangAktiv(store) {
  return store.data.users.some((u) => u.role === 'admin' && u.mustChange === true);
}

module.exports = { seed, standardZugangAktiv };
