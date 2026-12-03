# Notes: how it works, how I know it works, what comes next

The practical task (A, deep) for Modulos AG. `README.md` has the run steps, the endpoints and every rule with the words of Article 9 it serves.

## What it does

A risk team records each high-risk AI system as numbered assessment versions: draft → in review → approved → superseded, and back to draft when the approver asks for changes. A version holds the intended purpose, the notes Article 9 asks for (foreseeable misuse, interaction with the other requirements, the deployer's context, persons under 18 and other vulnerable groups, post-market data), and the risks. Each risk has its measures and its tests, and each test has its pass mark and runs.

The service enforces the parts of Article 9 a machine can check, and leaves judgement to people:
- A version can be submitted only when its list of gaps is empty. Each gap names its paragraph, for example 9(2)(b): a risk without severity and likelihood.
- The approver must be someone who did not work on that version. They write the overall judgement, state that the residual risk is acceptable (9(5)) and set the next review date (9(2)). Due reviews can be listed.
- Two things I did not find described in the three products I compared (ServiceNow, OneTrust, Vanta):
  - The approval quotes a fingerprint of exactly what the approver read. If anything changed since, it is refused.
  - A test's pass mark is fixed before its first result and cannot move after it (9(8), "prior defined metrics"). That is enforced by the server, not written in a procedure.
- Before signing, the approver accepts everything set aside in the version, each with a reason: withdrawn records, risks marked outside scope (9(3)), pass marks changed since the last approval, failed results that no longer count, and results repeated from an earlier version. Nothing is deleted.
- A new version opens for a scheduled review, post-market data (9(2)(c)), a substantial change or an incident.
- Every change to a system's records goes into a hash-chained history the database refuses to edit. One call checks the chain, replays every state change and holds each approval to the sign-off rules. So an approval that breaks the sign-off rules is reported, even when it was written straight into the database.
- People sign in with their own accounts. Admins create and disable accounts; nothing is deleted, so every approval keeps its approver. Repeated wrong passwords slow an attacker down without locking the real owner out.

## How I know it works

- 659 tests against a real PostgreSQL, not mocks. Each new test was first seen failing against a deliberately broken version of the code, then passing: for sign-in alone that was 121 named breaks. A test that cannot fail proves nothing.
- Every response the suite receives is checked against the published API description, and the history is re-verified after every approval. A change that breaks either fails the whole suite.
- The race conditions are tested with real parallel requests: two approvals at once give exactly one; two admins disabling each other leave one admin; 20 wrong passwords at once get at most 5 checks.
- Each change was read by a reviewer that did not write it, and walked through as real users would use it, from the README alone.

In production, I'd know it keeps working by watching:
- the history check run on every system every night: any "not ok" is an alarm;
- for keeping customers apart: an hourly check that every company table still has its rule and that no login the service can act as has gained a way round it, and two test companies that try each other's records after every deploy and must get 404;
- refusals by reason, e.g. "you worked on this version" or "the content changed since you read it": a rise means people are confused or something is wrong;
- reviews past their date;
- server errors: the expected number is zero.

And once a quarter, a compliance person re-reads a few approved versions against the history with an auditor's eye. The service checks completeness; it does not claim compliance.

## What I added after the first version

Each of these had a one-page design, made after looking at how three comparable products handle it, and each passed a review by an agent that did not write it before it was joined.
1. **Roles per AI system: writer and approver, never both** on one system, over time. I found no rule in the three products I read that stops one person writing and approving the same system. Role changes go into the same tamper-evident history.
2. **Customers kept apart by the database itself.** Row-level security on every table, links that cannot cross companies, and a restricted database user. The whole test suite runs the service as that user, so every test also exercises the rules. A separate database stays an option for customers who require it. The service refuses to start under a database login that could see past the rules: a superuser, a role that can skip row security, or the tables' owner.
3. **An address for monitoring tools (9(2)(c)).** A failing post-market result opens a new assessment version on its own, so nobody has to notice. The tool's key can only send. The same result sent twice counts once, and a failure can never be quietly replaced by a pass.
4. **A signed receipt of the history.** A customer keeps the receipt outside the service, and an offline checker proves later that the history wasn't rewritten. This closes the first version's main limit: someone with database administrator rights could rewrite the chain from some point onward. A receipt now proves the history up to its last entry.

After those: expiry per document, approval in several steps by risk level, scheduled test runs, and a screen. I left them out deliberately to keep the slice small.

## Limits I'd tell a customer about

The list of gaps is my reading of Article 9 and needs a legal expert's confirmation. A receipt proves the history up to its last entry, not after it, and the service signs the history it holds, even one already rewritten. The README lists every limit.

## How it was made: what the agents wrote, what I decided

AI agents (Claude Code) wrote all the code, the tests and the README. They also did the product research and wrote the designs and build instructions. I worked as the product owner, and decided:
- task A, deep;
- the two points that go further than what I found;
- that an approver must accept everything set aside;
- the writer-or-approver rule;
- the scope of the extension (own accounts rather than company sign-in);
- what was left out.

I approved every one-page design before any code, and every build instruction before it went to an implementing agent. The setup that made this reliable:
- an architect agent writes a one-page design and a short brief;
- a second agent checks the brief before any code;
- an implementing agent builds it;
- a fresh agent reviews the change, and another uses it as a person would.

Problems were caught before they shipped, among them:
- a forged approval that the history check would have passed;
- a default server setting that would have let anyone fake their address and get unlimited password guesses.

## Time

From reading the task to publishing this: about 20½ hours elapsed. The agents worked for about 9 of them, with me checking in; the rest was pauses, mostly the night. My own time was about 2 hours, mostly reading and deciding, spread over the day.
- The first build, its review and a round of fixes: about 2½ hours, overnight.
- A second round of fixes and the designs for the extension: about half an hour, in the morning.
- Sign-in, its review, and briefing the next four pieces: about 2 hours, in the afternoon.
- The four pieces above, their reviews and joining them: about 4 hours, in the evening.
