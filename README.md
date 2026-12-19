<p align="center"> <img src="https://raw.githubusercontent.com/qeeqbox/username-enumeration/main/content/username-enumeration.svg"></p>

Username enumeration happens when a device, software, or system reveals whether a specific username or account exists. Attackers use this information to build lists of valid accounts and mount targeted attacks.

## How Username Enumeration Works

1. Find entry points: Attackers target features that accept identifiers, such as login pages, password reset forms, registration flows, and API endpoints.
2. Test candidate names: They submit lists of usernames, emails, or user IDs to observe how the application reacts.
3. Compare responses: They look for differences in error text, status codes, response sizes, page content, or processing time between known and unknown accounts.
4. Harvest valid accounts: Save confirmed identifiers for credential attacks or social engineering.

## Common Username Enumeration Techniques

- Login error messages: Returning "Incorrect password" for existing users and "Account not found" for unknown ones confirms valid identifiers.
- Password reset flows: Confirming that a reset email was sent—or failing immediately on unknown addresses—reveals account existence.
- Registration forms: Indicating that a username or email is already taken exposes existing accounts, though this is often a deliberate usability trade-off during sign-up.
- HTTP response differences: Variations in HTTP status codes, response payload size, redirects, or UI elements can distinguish valid from invalid accounts.
- Response time analysis: Processing delays (for example, running password hashing only when a user record exists) can leak account validity, though remote network jitter often adds noise.
- API and web endpoints: Unauthenticated or overly verbose API responses, user-profile URLs, public member/author pages, and "forgot username" features can also expose valid accounts.

## Username Enumeration Impact

- Account discovery: Builds a list of active usernames or emails for further targeting.
- Credential attacks: Raises the efficiency of brute-force guessing and password spraying.
- Targeted social engineering: Enables more convincing phishing tailored to known users.
- Higher account-takeover risk: Combines confirmed identifiers with leaked or weak passwords to increase unauthorized access.

## Username Enumeration Mitigation

- Generic login messages: Return a uniform response (such as "Invalid username or password") for both valid and invalid accounts. Trade-off: Slightly less helpful for legitimate users who mistype their username.
- Uniform password reset responses: Return a neutral message (such as "If an account matches that identifier, reset instructions have been sent") regardless of existence. Trade-off: Legitimate users may not notice typos in their email or username right away.
- Registration safeguards: Use rate limiting, bot/CAPTCHA controls, or email verification rather than hiding availability completely. Trade-off: Hiding availability on sign-up can confuse returning users who already have an account.
- Response and timing normalization: Keep status codes, payloads, and work paths consistent (for example, performing dummy work when a user is not found). Trade-off: Remote timing signals can still be noisy, and uniform work adds minor overhead.
- Rate limiting: Throttle repeated login, lookup, and reset requests by IP, account, or session. Trade-off: Tune carefully so shared networks or legitimate retries aren't blocked.
- Multi-factor authentication (MFA): Blocks many takeovers even when an attacker knows a valid username and password. Trade-off: Defense in depth—does not prevent enumeration itself.
- Security testing: Check login, password reset, registration, and relevant API flows with both existing and nonexistent identifiers. Compare messages, status codes, response content, redirects, and timing; verify rate limits and confirm that responses do not reveal account existence. Review authentication and API code, use static and dynamic scanning, and conduct penetration testing. Trade-off: Tests only the flows and environments covered in scope.

## Example

Clone this current repo recursively
```sh
git clone --recurse-submodules https://github.com/qeeqbox/username-enumeration
```
Run the webapp using Python
```sh
python3 username-enumeration/vulnerable-web-app/webapp.py
```
Open the webapp in your browser 127.0.0.1:5142
<p align="center"> <img src="https://raw.githubusercontent.com/qeeqbox/username-enumeration/main/content/1.png"></p>
Use username: test and password: test to login
<p align="center"> <img src="https://raw.githubusercontent.com/qeeqbox/username-enumeration/main/content/2.png"></p>
The error indicates an incorrect username
<p align="center"> <img src="https://raw.githubusercontent.com/qeeqbox/username-enumeration/main/content/3.png"></p>
Use username: admin and password: test to login
<p align="center"> <img src="https://raw.githubusercontent.com/qeeqbox/username-enumeration/main/content/4.png"></p>
The error indicates an incorrect password, but the username is correct.
<p align="center"> <img src="https://raw.githubusercontent.com/qeeqbox/username-enumeration/main/content/5.png"></p>

## Code
When a user submits a username and password, the application verifies the existence of the username and checks the validity of the password. It then notifies the user whether the username is valid or invalid based on the authentication result.

```py
if parsed_url.path == "/login" and "username" in post_request_data and "password" in post_request_data:
    ret = self.check_creds(post_request_data['username'][0],post_request_data['password'][0])
    if isinstance(ret, list) and ret[0] == "valid":
        self.send_content(302, self.gen_cookie(ret[1],60*15,query_request_data)+[('Location', URL)], None)
        self.log_message("%s logged in" % post_request_data['username'][0])
        return
    elif isinstance(ret, list) and ret[0] == "password":
        if "debug" in post_request_data:
            if post_request_data["debug"][0] == "1":
                self.send_content(302, self.gen_cookie(ret[1],60*15,query_request_data)+[('Location', URL)], None)
                self.log_message("%s logged in" % post_request_data['username'][0])
                return
        self.send_content(401, [('Content-type', 'text/html')], self.msg_page(f"Password is wrong".encode("utf-8"), b"login"))
        return
    elif isinstance(ret, list) and ret[0] == "username" or isinstance(ret, list) and ret[0] == "error":
        self.send_content(401, [('Content-type', 'text/html')], self.msg_page(f"User {post_request_data['username'][0]} doesn't exist".encode("utf-8"), b"login"))
```