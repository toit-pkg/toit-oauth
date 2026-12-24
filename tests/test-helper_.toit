// Copyright (C) 2026 Toit contributors.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import encoding.url
import expect show *
import http
import oauth show LocalStorage

/**
Reads the parameters of a token request.

Token requests must be POST requests with the parameters in the body, encoded
  as a form. See https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.3.
*/
read-token-request request/http.RequestIncoming -> Map:
  expect-equals "POST" request.method
  expect-equals "application/x-www-form-urlencoded" (request.headers.single "Content-Type")
  expect request.query.parameters.is-empty
  body := request.body.read-all.to-string
  return (url.QueryString.parse "?$body").parameters

/**
A $LocalStorage backed by an in-memory map for testing.
*/
class TestLocalStorage implements LocalStorage:
  value_/any := null

  constructor --initial/any=null:
    value_ = initial

  has-auth -> bool: return value_ != null
  get-auth -> any?: return value_
  set-auth value/any -> none: value_ = value
  remove-auth -> none: value_ = null
