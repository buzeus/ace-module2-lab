/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateIPv4 (ip: string): boolean {
  const parts = ip.split('.').map(Number)
  if (parts.length !== 4 || parts.some(isNaN)) {
    return false
  }
  const [a, b, c, d] = parts

  // 127.0.0.0/8 (Loopback)
  if (a === 127) return true
  // 10.0.0.0/8 (Private)
  if (a === 10) return true
  // 172.16.0.0/12 (Private)
  if (a === 172 && b >= 16 && b <= 31) return true
  // 192.168.0.0/16 (Private)
  if (a === 192 && b === 168) return true
  // 169.254.0.0/16 (Link-local)
  if (a === 169 && b === 254) return true
  // 0.0.0.0/8 (Broadcast/Unspecified)
  if (a === 0) return true
  // 100.64.0.0/10 (Shared address space)
  if (a === 100 && b >= 64 && b <= 127) return true
  // 192.0.0.0/24 (IETF Protocol Assignments)
  if (a === 192 && b === 0 && c === 0) return true
  // 192.0.2.0/24 (TEST-NET-1)
  if (a === 192 && b === 0 && c === 2) return true
  // 198.18.0.0/15 (Benchmark testing)
  if (a === 198 && b >= 18 && b <= 19) return true
  // 198.51.100.0/24 (TEST-NET-2)
  if (a === 198 && b === 51 && c === 100) return true
  // 203.0.113.0/24 (TEST-NET-3)
  if (a === 203 && b === 0 && c === 113) return true
  // 224.0.0.0/4 (Multicast)
  if (a >= 224 && a <= 239) return true
  // 240.0.0.0/4 (Reserved)
  if (a >= 240) return true

  return false
}

function isPrivateIPv6 (ip: string): boolean {
  const cleanIp = ip.trim().toLowerCase()

  // Loopback (::1) and Unspecified (::)
  if (cleanIp === '::1' || cleanIp === '0:0:0:0:0:0:0:1' || cleanIp === '::' || cleanIp === '0:0:0:0:0:0:0:0') {
    return true
  }

  // Link-local (fe80::/10)
  if (cleanIp.startsWith('fe80:') || cleanIp.startsWith('fe80::')) {
    return true
  }

  // Unique local (fc00::/7) -> fc or fd
  if (cleanIp.startsWith('fc') || cleanIp.startsWith('fd')) {
    const secondChar = cleanIp[2]
    if (secondChar === ':' || (secondChar >= '0' && secondChar <= '9') || (secondChar >= 'a' && secondChar <= 'f')) {
      return true
    }
  }

  // IPv4-mapped IPv6 address format: e.g. ::ffff:192.168.1.1 or ::ffff:c0a8:0101
  if (cleanIp.startsWith('::ffff:')) {
    const mapped = cleanIp.substring(7)
    if (mapped.includes('.')) {
      return isPrivateIPv4(mapped)
    } else {
      // IPv4 mapped in hex: ::ffff:7f00:0001
      const parts = mapped.split(':')
      if (parts.length === 2) {
        const hex = parts.join('')
        if (hex.length === 8) {
          const a = parseInt(hex.substring(0, 2), 16)
          const b = parseInt(hex.substring(2, 4), 16)
          const c = parseInt(hex.substring(4, 6), 16)
          const d = parseInt(hex.substring(6, 8), 16)
          return isPrivateIPv4(`${a}.${b}.${c}.${d}`)
        }
      }
    }
  }

  return false
}

async function isPrivateAddress (hostname: string): Promise<boolean> {
  try {
    let cleanHostname = hostname
    if (cleanHostname.startsWith('[') && cleanHostname.endsWith(']')) {
      cleanHostname = cleanHostname.slice(1, -1)
    }
    const addresses = await dns.promises.lookup(cleanHostname, { all: true })
    for (const { address } of addresses) {
      if (address.includes(':')) {
        if (isPrivateIPv6(address)) return true
      } else {
        if (isPrivateIPv4(address)) return true
      }
    }
    return false
  } catch (error) {
    return false
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          const parsedUrl = new URL(url)
          if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
            throw new Error('Only http and https protocols are allowed')
          }
          if (await isPrivateAddress(parsedUrl.hostname)) {
            throw new Error('SSRF protection: Private/local IP addresses are not allowed')
          }

          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
