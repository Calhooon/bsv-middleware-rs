// The reference's own client as a check of this repository: the example
// server (examples/axum_server.rs), driven by the reference SDK's AuthFetch
// (@bsv/sdk, the version pinned in package.json) with a wallet that signs and
// needs no coins. The payment it makes spends a transaction this script
// writes and proves with a one-leaf proof whose root the example's header
// service is given; nothing is broadcast.
//
//   node tools/reference-client/check.mjs <path to the axum_server binary>
//
// Exits 0 when every answer is the expected status and code, else 1.

import { spawn } from 'node:child_process'
import { once } from 'node:events'
import {
  AuthFetch,
  Beef,
  LockingScript,
  MerklePath,
  P2PKH,
  PrivateKey,
  ProtoWallet,
  PublicKey,
  Transaction,
  Utils,
  createNonce
} from '@bsv/sdk'

const HEIGHT = 850000
const PRICE = 100
const server = process.argv[2]
if (server === undefined) {
  console.error('usage: node check.mjs <path to the axum_server binary>')
  process.exit(2)
}
const port = process.env.PORT ?? String(39000 + Math.floor(Math.random() * 1000))
const base = `http://127.0.0.1:${port}`

const payerKey = PrivateKey.fromRandom()

// A funding transaction paying the payer, proven at HEIGHT by a one-leaf
// proof: its root is its txid.
function fundingTransaction (satoshis) {
  const tx = new Transaction()
  tx.addInput({
    sourceTXID: Utils.toHex(Array.from({ length: 32 }, () => Math.floor(Math.random() * 256))),
    sourceOutputIndex: 0,
    unlockingScript: new P2PKH().lock(payerKey.toAddress()),
    sequence: 0xffffffff
  })
  tx.addOutput({ satoshis, lockingScript: new P2PKH().lock(payerKey.toAddress()) })
  const txid = tx.id('hex')
  tx.merklePath = new MerklePath(HEIGHT, [[{ offset: 0, hash: txid, txid: true }]])
  return tx
}

// One funding transaction per payment, so each payment is a new transaction.
const fundings = Array.from({ length: 4 }, () => fundingTransaction(10_000))

// A payment of `satoshis` to `lockingScript` spending a funding transaction:
// its Atomic BEEF (or plain BEEF when `atomic` is false) and its txid.
async function payment (funding, lockingScript, satoshis, atomic = true) {
  const tx = new Transaction()
  tx.addInput({
    sourceTransaction: funding,
    sourceOutputIndex: 0,
    unlockingScriptTemplate: new P2PKH().unlock(payerKey)
  })
  tx.addOutput({ satoshis, lockingScript })
  await tx.sign()
  const beef = new Beef()
  beef.mergeTransaction(tx)
  const txid = tx.id('hex')
  return { txid, bytes: atomic ? beef.toBinaryAtomic(txid) : beef.toBinary() }
}

// A wallet that signs (ProtoWallet) and pays from the funding transactions
// above; it needs no coins and broadcasts nothing.
class CheckWallet extends ProtoWallet {
  constructor () {
    super(payerKey)
    this.prepared = new Map()
    this.next = 3
  }

  async createAction (args) {
    if (args.options?.sendWith !== undefined) {
      return {
        sendWithResults: args.options.sendWith.map(txid => ({ txid, status: 'unproven' }))
      }
    }
    const output = args.outputs[0]
    const { txid, bytes } = await payment(
      fundings[this.next--],
      LockingScript.fromHex(output.lockingScript),
      output.satoshis
    )
    this.prepared.set(txid, bytes)
    return { txid, tx: bytes, noSendChange: [] }
  }

  async abortAction () {
    return { aborted: true }
  }

  async isAuthenticated () {
    return { authenticated: true }
  }

  async waitForAuthentication () {
    return { authenticated: true }
  }

  async getNetwork () {
    return { network: 'mainnet' }
  }
}

const results = []
function expect (name, response, status, code, body) {
  const got = `${response.status} ${body?.code ?? ''}`.trim()
  const want = `${status} ${code ?? ''}`.trim()
  const ok = got === want
  results.push({ name, ok, got, want })
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}: ${got}${ok ? '' : ` (expected ${want})`}`)
  return ok
}

function check (name, ok, detail = '') {
  results.push({ name, ok })
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${detail === '' ? '' : `: ${detail}`}`)
}

async function json (response) {
  const text = await response.text()
  try {
    return JSON.parse(text)
  } catch {
    return { text }
  }
}

async function main () {
  // One root per height: each funding transaction is proven at its own
  // height.
  const roots = fundings.map((f, i) => {
    f.merklePath = new MerklePath(HEIGHT + i, [[{ offset: 0, hash: f.id('hex'), txid: true }]])
    return `${HEIGHT + i}:${f.id('hex')}`
  })
  const child = spawn(server, [], {
    env: { ...process.env, PORT: port, EXAMPLE_HEADER_ROOTS: roots.join(',') },
    stdio: ['ignore', 'pipe', 'inherit']
  })
  console.log(`example server pid ${child.pid} on port ${port}`)
  try {
    let seen = ''
    child.stdout.setEncoding('utf8')
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('the example did not start')), 30_000)
      child.stdout.on('data', chunk => {
        seen += chunk
        if (seen.includes('Listening on')) {
          clearTimeout(timer)
          resolve()
        }
      })
      child.on('exit', code => reject(new Error(`the example exited ${code}`)))
    })
    await run()
  } finally {
    child.kill('SIGTERM')
    if (child.exitCode === null && child.signalCode === null) await once(child, 'exit')
    console.log(`example server pid ${child.pid} stopped`)
  }
  const failed = results.filter(r => !r.ok)
  console.log(`${results.length - failed.length} of ${results.length} checks passed`)
  process.exit(failed.length === 0 ? 0 : 1)
}

async function run () {
  const wallet = new CheckWallet()
  const client = new AuthFetch(wallet)

  // The handshake, and an authenticated answer the client verifies.
  const hello = await client.fetch(`${base}/api/hello`, { method: 'GET' })
  expect('handshake and a free authenticated request', hello, 200, undefined, {})
  await hello.text()

  // The 402 and its headers.
  const challenge = await client.fetch(`${base}/api/generate`, {
    method: 'POST',
    allowPayments: false
  })
  const challengeBody = await json(challenge)
  expect('no payment: 402', challenge, 402, 'ERR_PAYMENT_REQUIRED', challengeBody)
  const h = name => challenge.headers.get(name)
  check('402 x-bsv-payment-version', h('x-bsv-payment-version') === '1.0', h('x-bsv-payment-version'))
  check(
    '402 x-bsv-payment-satoshis-required',
    h('x-bsv-payment-satoshis-required') === String(PRICE),
    h('x-bsv-payment-satoshis-required')
  )
  check('402 x-bsv-payment-derivation-prefix', typeof h('x-bsv-payment-derivation-prefix') === 'string')
  check('402 x-bsv-payment-transports', h('x-bsv-payment-transports') === 'header', h('x-bsv-payment-transports'))
  check('402 body satoshisRequired', challengeBody.satoshisRequired === PRICE)

  // A payment under the challenge's prefix, built as the reference's client
  // builds one (BRC-29, protocol [2, '3241645161d8']).
  const prefix = h('x-bsv-payment-derivation-prefix')
  const serverKey = h('x-bsv-auth-identity-key')
  const suffix = await createNonce(wallet)
  const { publicKey } = await wallet.getPublicKey({
    protocolID: [2, '3241645161d8'],
    keyID: `${prefix} ${suffix}`,
    counterparty: serverKey
  })
  const lockingScript = new P2PKH().lock(PublicKey.fromString(publicKey).toAddress())
  const header = bytes =>
    JSON.stringify({
      derivationPrefix: prefix,
      derivationSuffix: suffix,
      transaction: Utils.toBase64(bytes)
    })
  const send = bytes =>
    client.fetch(`${base}/api/generate`, {
      method: 'POST',
      headers: { 'x-bsv-payment': header(bytes) },
      allowPayments: false
    })

  // A payment that is not Atomic BEEF: refused, the prefix kept.
  const plain = await payment(fundings[0], lockingScript, PRICE, false)
  const notAtomic = await send(plain.bytes)
  const notAtomicBody = await json(notAtomic)
  expect('a payment that is not Atomic BEEF', notAtomic, 400, 'ERR_INVALID_PAYMENT', notAtomicBody)
  check(
    'its description says what to send',
    String(notAtomicBody.description).includes('Atomic BEEF'),
    notAtomicBody.description
  )

  // The same payment as Atomic BEEF under the same prefix: served (the
  // example's wallet side is a stub: its handler does not internalize).
  const atomic = await payment(fundings[0], lockingScript, PRICE, true)
  const paid = await send(atomic.bytes)
  const paidBody = await json(paid)
  expect('the payment as Atomic BEEF', paid, 200, undefined, paidBody)
  check(
    'x-bsv-payment-satoshis-paid',
    paid.headers.get('x-bsv-payment-satoshis-paid') === String(PRICE),
    paid.headers.get('x-bsv-payment-satoshis-paid')
  )

  // The prefix presented twice.
  const again = await send(atomic.bytes)
  expect('the prefix presented twice', again, 409, 'ERR_PAYMENT_REPLAYED', await json(again))
  const other = await payment(fundings[1], lockingScript, PRICE, true)
  const second = await send(other.bytes)
  expect('a second transaction under a spent prefix', second, 400, 'ERR_INVALID_DERIVATION_PREFIX', await json(second))

  // The reference client's own paid flow: a 402, its wallet's payment, the
  // paid retry.
  const flow = await client.fetch(`${base}/api/generate`, { method: 'POST' })
  const flowBody = await json(flow)
  expect("the reference client's paid request", flow, 200, undefined, flowBody)
  check(
    'its x-bsv-payment-satoshis-paid',
    flow.headers.get('x-bsv-payment-satoshis-paid') === String(PRICE),
    flow.headers.get('x-bsv-payment-satoshis-paid')
  )
}

main().catch(error => {
  console.error(error)
  process.exit(1)
})
