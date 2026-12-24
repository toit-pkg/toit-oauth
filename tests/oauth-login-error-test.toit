// Copyright (C) 2026 Toit contributors.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import encoding.json
import encoding.url
import expect show *
import http
import log
import monitor
import net

import oauth show *

import .test-helper_

main:
  network := net.open
  // The user doesn't allow the access.
  test-error network
      --redirect-query="error=access_denied&error_description=No+way"
      --expected-error="access_denied"
      --expected-description="No way"
  // The provider doesn't accept the code.
  test-error network
      --redirect-query="code=fake-code"
      --expected-error="invalid_grant"
      --expected-description="Bad code"
  network.close

/** The error must reach the caller of `ensure-authenticated`. */
test-error network/net.Client
    --redirect-query/string
    --expected-error/string
    --expected-description/string:
  socket := network.tcp-listen 0
  port := socket.local-address.port
  server := http.Server --logger=(log.default.with-level log.FATAL-LEVEL)
  server-task := task --background::
    server.listen socket:: | request/http.RequestIncoming writer/http.ResponseWriter |
      request.body.drain
      writer.write-headers 400
      writer.out.write (json.encode {
        "error": "invalid_grant",
        "error_description": "Bad code",
      })

  oauth-client := OAuth.localhost
      --client-id="my-client"
      --client-secret="my-secret"
      --endpoint="http://localhost:$port/authorize"
      --token-url="http://localhost:$port/token"
      --root-certificates=[]
      --scopes=["scope1"]
      --redirect-path="/cb"
      --local-storage=TestLocalStorage

  auth-url-latch := monitor.Latch
  done-latch := monitor.Latch
  task::
    done-latch.set
        catch:
          with-timeout --ms=5_000:
            oauth-client.ensure-authenticated --network=network: | authn-url _ |
              auth-url-latch.set authn-url

  parameters := (url.QueryString.parse auth-url-latch.get).parameters
  client := http.Client network
  response := client.get
      --uri="$parameters["redirect_uri"]?$redirect-query&state=$parameters["state"]"
  page := response.body.read-all.to-string
  client.close

  error := done-latch.get
  expect error is AuthException
  expect-equals expected-error (error as AuthException).error-code
  expect-equals expected-description (error as AuthException).error-description
  expect (page.contains "failed")
  expect-not oauth-client.is-authenticated

  server-task.cancel
  socket.close
