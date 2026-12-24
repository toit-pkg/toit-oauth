// Copyright (C) 2026 Toit contributors.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import encoding.json
import expect show *
import http
import log
import net

import oauth show *

import .test-helper_

main:
  network := net.open
  test-expired network --refresh-token=null
  test-expired network --refresh-token="revoked"
  test-server-error network
  network.close

EXPIRED-TOKEN ::= {
  "access_token": "AT-1",
  "token_type": "bearer",
  "expires_at_epoch_ms": (Time.now - (Duration --s=10)).ms-since-epoch,
}

/** The token can't be refreshed, so the user has to log in again. */
test-expired network/net.Client --refresh-token/string?:
  storage := TestLocalStorage --initial=EXPIRED-TOKEN.copy
  if refresh-token: storage.get-auth["refresh_token"] = refresh-token

  login-count := 0
  with-provider network storage --refresh-status=400 --refresh-error="invalid_grant": | client/OAuth |
    client.ensure-authenticated --network=network: login-count++
    expect client.is-authenticated
    // The provider returned "Bearer" as type.
    expect-equals "Bearer AT-2" client.auth-headers["Authorization"]
  expect-equals 1 login-count
  expect-equals "AT-2" storage.get-auth["access_token"]

/** If the provider is down, the token must be kept. */
test-server-error network/net.Client:
  storage := TestLocalStorage --initial=EXPIRED-TOKEN.copy
  storage.get-auth["refresh_token"] = "RT-1"

  with-provider network storage --refresh-status=503 --refresh-error=null: | client/OAuth |
    exception := catch:
      client.ensure-authenticated --network=network: throw "block should not be invoked"
    expect exception is AuthException
    expect-equals 503 (exception as AuthException).status-code
  expect-equals "RT-1" storage.get-auth["refresh_token"]

with-provider network/net.Client storage/LocalStorage --refresh-status/int --refresh-error/string? [block]:
  socket := network.tcp-listen 0
  url := "http://localhost:$socket.local-address.port"

  server := http.Server --logger=(log.default.with-level log.FATAL-LEVEL)
  server-task := task --background::
    server.listen socket:: | request/http.RequestIncoming writer/http.ResponseWriter |
      body := request.body.read-all.to-string
      if request.path == "/device":
        writer.out.write (json.encode {
          "device_code": "DC-1",
          "user_code": "USER123",
          "verification_uri": "$url/verify",
          "expires_in": 60,
          "interval": 0,
        })
      else if body.contains "device_code":
        writer.out.write (json.encode {
          "access_token": "AT-2",
          "token_type": "Bearer",
          "expires_in": 3600,
        })
      else:
        writer.write-headers refresh-status
        writer.out.write (json.encode (refresh-error ? {"error": refresh-error} : {:}))

  client := OAuth.device
      --client-id="my-client"
      --endpoint-url="$url/device"
      --token-url="$url/token"
      --root-certificates=[]
      --scopes=["scope1"]
      --local-storage=storage

  block.call client

  server-task.cancel
  socket.close
