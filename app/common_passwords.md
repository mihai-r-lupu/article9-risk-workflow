# common_passwords.txt

The passwords this service refuses: every entry of 8 characters or more in a list of the
100,000 most common passwords, case-folded, with doubles removed (38,451 lines).

- Source: [SecLists](https://github.com/danielmiessler/SecLists),
  `Passwords/Common-Credentials/xato-net-10-million-passwords-100000.txt`,
  at commit `081acf4308a0822a92d90fbb044f8393985f00ee`.
- SHA-256 of the source file:
  `1472aafa2561df5e3293aee252aee3ca660c12b399a283cf808bb01b39be388b`.
- Made from it with:

  ```sh
  python3 -c 'import sys; raw = open(sys.argv[1], encoding="utf-8").read().splitlines(); open(sys.argv[2], "w", encoding="utf-8").write("\n".join(dict.fromkeys(p.casefold() for p in raw if len(p) >= 8)) + "\n")' \
    xato-net-10-million-passwords-100000.txt common_passwords.txt
  ```

## Licence of the source

```
MIT License

Copyright (c) 2018 Daniel Miessler

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
