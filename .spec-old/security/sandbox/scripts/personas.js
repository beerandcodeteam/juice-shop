// Semeadura das personas do sandbox: usa o modelo User da propria aplicacao
// (setter de senha = security.hash, validacao de role). Le /personas/personas.env.
'use strict'
const fs = require('node:fs')
process.chdir('/juice-shop')
const { sequelize } = require('/juice-shop/build/models/index')
const { UserModel } = require('/juice-shop/build/models/user')

// papel do ACCESS.md -> valor da coluna role
const roleColumn = { ADMIN: 'admin', CUSTOMER: 'customer', AUTHENTICATED: 'customer' }

const vars = {}
for (const line of fs.readFileSync('/personas/personas.env', 'utf8').split('\n')) {
  const i = line.indexOf('=')
  if (i > 0) vars[line.slice(0, i)] = line.slice(i + 1)
}

async function main () {
  let n = 0
  for (const role of Object.keys(roleColumn)) {
    for (const actor of ['A', 'B']) {
      const p = 'PERSONA_' + role + '_' + actor + '_'
      const id = Number(vars[p + 'ID'])
      const email = vars[p + 'LOGIN']
      const password = vars[p + 'PASSWORD']
      if (!id || !email || !password) throw new Error('persona incompleta: ' + p)
      const existing = await UserModel.findByPk(id, { paranoid: false })
      if (existing) await existing.destroy({ force: true })
      await UserModel.create({ id, email, password, role: roleColumn[role] })
      n++
    }
  }
  await sequelize.close()
  console.error('personas semeadas: ' + n)
}

main().catch((err) => { console.error(err); process.exit(1) })
