=== Vibresa Chat Apps ===
Contributors: vibresa
Tags: chatgpt, claude, mcp, elementor, woocommerce
Requires at least: 6.4
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 0.7.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Let people search your products and pages, contact you and fill in your Elementor forms from inside ChatGPT and Claude.

== Description ==

Your customers already ask ChatGPT and Claude what to buy and where to go. This plugin lets your site answer them there, in your site's own look.

Vibresa builds an app for your site that runs inside ChatGPT and Claude. This plugin is the door the app uses to read your site and to pass on messages from your customers.

= How it works =

1. Install the plugin and press Connect under Settings > ChatGPT & Claude. Your site needs to use https.
2. A Vibresa page opens in a new tab. Sign in there. You do not need to sign in beforehand. Vibresa checks that you control this site and connects it to your Vibresa account.
3. Back in WordPress, choose what ChatGPT and Claude may do: read your public content, take contact requests, or fill in your Elementor forms.
4. Add Vibresa to your ChatGPT or Claude (https://standard.vibresa.com/standard/share), sign in with the same account, and paste your website's address there. You get your app inside ChatGPT and Claude in a few minutes, in your site's own look. You can change the app as well.
5. Share the app's link. People add the app to ChatGPT or Claude.
6. When someone asks about your site in the chat, the app reads your site through this plugin and shows the answer as a card in the conversation. If they send you a message, it comes to your site.

= Example =

Say you run a shop that sells lamps. Someone who has added your app sends ChatGPT a photo of their living room and asks: "This is my living room. Which of your lamps would make it feel cozy?"

ChatGPT looks at the photo, then uses your app to search your real catalogue through this plugin and shows the lamps that suit the room, with their pictures and prices, in your site's look, with links to the product pages on your site. They can compare the picks or narrow them down in the same conversation (see the last screenshot). They then write: "Can someone call me about delivery?" If you turned on contact requests, the message appears under Chat requests and in your inbox.

Buying still happens on your site. The plugin does not take orders or payments in the chat.

What ChatGPT and Claude can do with your site, once you turn it on:

* Search your published products, if WooCommerce is active.
* Show one product with its price, stock, pictures and details.
* List your product categories.
* Search your published pages and posts.
* Send you a contact request (name, email, message). It is saved under Chat requests and emailed to you. This one is off until you turn it on, and it only accepts requests from your connected Vibresa app.
* Let a customer sign in to your app with the account they already have on your site, and then see their own account details and, if WooCommerce is active, their own orders. Off until you turn it on. See "Customer sign-in" below.
* Fill in your Elementor forms, if Elementor Pro is active. The form's own required fields and field types are checked, then the form runs the actions you set on it in Elementor (email, Collect Submissions and the rest), just like a form sent from your site. If Elementor Pro's form handling cannot be reached, the form is saved under Chat requests and emailed to you instead. Off until you turn it on; only accepts requests from your connected Vibresa app.

What it never shares: drafts, private or password-protected content, form submissions, or anything your public site does not already show. Customer and order details are shown only to the customer they belong to, and only after that customer has logged in on your site and pressed Allow (see "Customer sign-in" below). They are off unless you turn Customer sign-in on.

The read abilities are registered with the WordPress Abilities API (WordPress 6.9 and later), so other agents on your site, such as Angie, can use them too.

= Customer sign-in =

This part is off until you tick "Let customers sign in to the app with their account on this site" under Settings > ChatGPT & Claude. It needs a connected site, https, a permalink structure other than Plain, and PHP's openssl and curl extensions.

When it is on, this is what a customer sees:

1. In ChatGPT or Claude, your app asks them to sign in. A browser window opens on your site.
2. If they are not logged in, they see your site's own login page and log in there. The app and Vibresa never see the password.
3. Your site shows a page that names the app and lists what it is asking for: their name, their email address, and (with WooCommerce) their orders. They press Allow or Cancel. Your site remembers an Allow, so the same customer is not asked again each time they sign in to the same app. They are asked again if the app asks for more, after 30 days without signing in, and at the latest 180 days after they pressed Allow.
4. After Allow, the app can ask your site for that customer's own name, email address and orders. It cannot ask for anyone else's, and it cannot do anything else on your site: the sign-in does not log the app in to WordPress.

Things to know:

* Only your connected Vibresa app can use this. Vibresa tells your site the app's address in a signed request, and your site refuses every other app.
* Any account on your site can sign in this way, whatever its role, because the app only ever receives that person's own details.
* Your site tells the app that the email address is not verified, because WordPress does not check that an address belongs to the person who typed it.
* Orders placed as a guest are not shown, even if they used the same email address.
* A customer can see which apps they allowed, and withdraw one, on their profile page and (with WooCommerce) on My account. An administrator can do the same for a user under Users. Withdrawing signs the app out for that customer.
* A customer is signed out of the app, and their Allow is forgotten, when they change or reset their password (on your site's own pages, on WooCommerce's, or any other way), when their account is deleted or removed from this site of a network, when you turn this setting off, when you press Disconnect, and when you connect the site again.
* Only apps at an address on vibresa.com can be set up, and your dashboard shows a notice when the list of apps changes.
* Signing out, switching accounts, limits and Site Health: see the FAQ.

= Before you install =

This is an early release. Please read this before you install it on a site that matters.

* Try it on a staging copy of your site first.
* The Elementor forms part follows how Elementor Pro handles a form sent from a web page. It has not yet been tested with a real copy of Elementor Pro. If that part cannot start, the plugin uses its own Chat requests store and email, and its answer says which one it used. Check your first chat form in Elementor > Submissions and in your inbox.
* You need a Vibresa account.
* Press Connect on Settings > ChatGPT & Claude. A Vibresa page opens in a new tab where you sign in. For ten minutes the plugin puts a fingerprint of a one-time code at /.well-known/vibresa-claim.txt so Vibresa can check that you control the site. The code itself only goes to Vibresa.
* The plugin makes one kind of outgoing request, and only while Customer sign-in is on: it fetches your app's public description from the app's own address (see "External services"). Everything else is Vibresa calling in. (Your Elementor form actions, such as a webhook or a mailing list, still run when a form arrives from the chat, as they do for your site's visitors.)
* Customer sign-in is new in this version and has not yet been used on live shops. Try it with a test customer first.

= What data leaves your site =

Only when Vibresa asks for it, and only to the caller that asked:

* Public description, at /wp-json/vibresa/v1/info and /wp-json/vibresa/v1/abilities: your site address, whether the site is connected and which of the switches below are on. While Read is on, the list of what ChatGPT and Claude may do. While Read or Elementor forms is on, and Elementor Pro is active, the forms on your published pages and posts: each form's name, the page it is on, and its fields (label, type, whether required, the choices of a list). Not what people sent through them, and not the values of hidden fields.
* Read results, while Read is on: titles, excerpts, links and dates of published pages and posts; name, price, stock, pictures, description and categories of visible products.
* Once, at Connect: the shared secret that signs Vibresa's requests and the plugin's version, handed to Vibresa over https.
* After a contact request or a form from the chat: whether it was received, whether the email went out, which path handled it, and your form's success message.
* While Customer sign-in is on: the addresses of your site's sign-in (public); and, to your connected app, for a customer who logged in on your site and pressed Allow: a random id your site made for that customer (not their user number), their name, their email address, and their own orders (number, date, status, total, currency, and each item's name, quantity and total). No postal address, phone number or payment details.

Contact requests and form entries come into your site; the plugin does not send them anywhere else.

= Elementor =

If Elementor is active, you get a dashboard box and a notice on Elementor's screens that link to the settings page. With Elementor Pro, your forms can also be filled in from the chat (see above). Forms inside popups, headers, footers and global widgets are not found yet; forms placed on a page or post are.

== External services ==

This plugin connects your site to Vibresa, the service that builds and hosts the app people use inside ChatGPT and Claude. Without a Vibresa account the plugin has nothing to connect to.

* When you press Connect, your browser opens a page on standard.vibresa.com with your site's address and a one-time code in the link. The code is after the # sign, a part of the link that browsers do not send to any server; the Vibresa page reads it and sends it to Vibresa.
* After that, Vibresa's servers call your site. They read what is listed under "What data leaves your site" above, and send the contact requests and form entries people make in the chat.
* Only while Customer sign-in is on, your site calls your app. The app runs on Vibresa, at its own address (for example https://your-app.vibresa.com). Your site fetches the app's public description from https://<your app's address>/oauth/client.json when Vibresa sets the app up for sign-in, and again from time to time when the app signs a customer in (at most every ten minutes, unless the app has changed its key). The request sends nothing about your customers. Like any request your site makes, it carries your server's IP address and WordPress's usual User-Agent, which includes your site's address. What comes back is the app's name, the addresses customers are sent back to (after signing in, and after signing out of your site), and the public key your site uses to check that a request really comes from your app.
* What a person types in the chat is handled by the chat service they use (ChatGPT by OpenAI or Claude by Anthropic) and passes through Vibresa on its way to your site.

ChatGPT is a trademark of OpenAI and Claude is a trademark of Anthropic. Vibresa and this plugin are not affiliated with, sponsored by or endorsed by either company.

Vibresa's terms: https://builder.vibresa.com/terms/builder
Vibresa's privacy notice: https://builder.vibresa.com/privacy

== Installation ==

1. Upload the plugin folder to /wp-content/plugins/ or install it from the Plugins screen.
2. Activate it.
3. Go to Settings > ChatGPT & Claude and press Connect.
4. Choose what ChatGPT and Claude may do, and save.

== Screenshots ==

1. The settings page: connect your site and choose what ChatGPT and Claude may do.
2. For reference, what a Vibresa app looks like in ChatGPT: a three-day family plan made from a tour site's own tours.
3. For reference, what a Vibresa app looks like in Claude: a morning and night routine from a shop's own products, within a budget.
4. A WordPress lamp shop as a Vibresa app in ChatGPT: a customer sends a photo of their room and gets matching lamps from the shop's catalogue.
5. The customer's room and the lamps the app picked for it from the shop's real catalogue, side by side.

== Frequently Asked Questions ==

= Does this cost anything? =

The plugin is free. Using it needs a Vibresa account: https://standard.vibresa.com/standard/share. Vibresa's plans are explained when you sign in, and its terms of purchase are at https://builder.vibresa.com/terms.

= Does it slow my site down? =

No. It adds nothing to your public pages. It only answers requests to /wp-json/vibresa/v1. The list of Elementor forms is kept for up to 12 hours and rebuilt after you save a page.

= Will Vibresa's checks fill my inbox with test messages? =

No. Vibresa tests a form with a signed "test" request: the plugin checks it exactly as it would a real one and then stops. Nothing is saved or emailed, and no Elementor action runs. Test requests are limited to 30 an hour.

= Is a captcha on my Elementor form checked for chat entries? =

No: a person in a chat cannot solve it. Instead, only your connected Vibresa app can send a form (each request is signed), and the plugin limits how many it accepts: 60 an hour from Vibresa, 5 an hour per chat visitor, 5 an hour per email address.

= How do I stop it? =

Untick Read, Contact requests, Elementor forms and Customer sign-in and save, or press Disconnect, or deactivate the plugin.

= Does the app get my customers' passwords? =

No. A customer types their password only on your site's own login page. Your site then gives the app a key that works for that one customer, for their name, email address and orders only. The plugin stores a fingerprint of each key, never the key itself.

= Can the app see all my orders? =

No. It can ask only for the orders of the customer who signed in and pressed Allow, one customer at a time. It cannot list customers or orders.

= What happens when a customer signs out inside the app? =

Signing out inside the app ends the app's access at once. Your site still remembers the Allow, so the customer is not shown the Allow page again, but the app can ask your site to have them type their password again before it signs them in, even if they are still logged in on your site. To make an app ask for Allow again they use Withdraw.

After signing out inside the app, the customer can also sign out of your site: the app shows a link, "Also sign out of" your site's address, that opens a page on your site. That page names the app and asks "Sign out" or "Stay signed in"; only "Sign out" logs them out, and only in that browser. Your site then sends them back to the app's own "signed out" page, and only if the app registered that exact address. Nothing else is changed: their Allow and their other logins stay as they are.

= Can a customer switch to another account? =

Yes. When the app offers "use another account", your site shows who is logged in and lets the customer continue or log out of your site and log in as somebody else.

= My site is behind a proxy or CDN. Do the sign-in limits still work? =

Limits on how often the sign-in can be called are counted per logged-in customer and per app. For a browser nobody is logged in on, only refused requests are counted, per IP address. If your site is behind a proxy or CDN, every visitor has the proxy's address; a developer can tell the plugin which header your proxy sets with the vibresa_chat_apps_client_ip filter.

= Can an app that is not on vibresa.com sign my customers in? =

Not unless you allow it. Vibresa runs every app at an address on vibresa.com, and the plugin accepts only those. If you run an app elsewhere, a developer can add its host with the vibresa_signin_client_host_suffixes filter. Every change to the list of apps shows a notice in your dashboard.

= How do I check that apps can find my site's sign-in? =

Tools > Site Health shows whether apps reach the sign-in at its standard address under /.well-known/ or at its second address under /wp-json/. Your Vibresa app works with either.

= What happens when I delete the plugin? =

Its settings, keys and counters are removed, and so is the table that holds customer sign-ins, which signs every customer out of the app. Saved chat requests are removed only if you ticked "Also delete saved chat requests". Entries saved by Elementor stay in Elementor.

== Privacy ==

When a person sends a contact request or fills in a form from ChatGPT or Claude, what they enter (such as name, email address and message) is passed to your site through Vibresa. A contact request is stored in your WordPress database and emailed to your admin address. An Elementor form is handled by the actions you set on it in Elementor (for example saved under Elementor > Submissions and emailed), or, if that is not possible, stored under Chat requests and emailed to your admin address. The plugin adds suggested text for your privacy policy under Settings > Privacy (with a paragraph on Customer sign-in while that is on), and its chat requests show up in Tools > Export Personal Data and Tools > Erase Personal Data. Entries saved by Elementor are Elementor's to export and erase.

When a customer signs in to your app with their account on your site (Customer sign-in), your site keeps a record of that sign-in in its own table: the customer's user number, which app it is for, what they allowed and when, and fingerprints of the keys the app holds. It holds no name, email address or password. Your site also keeps one random id per customer who signed in, in that customer's user record; it is what the app knows them by, and it is removed with the account or with the plugin. The record is removed when it expires, when the customer withdraws it, when the customer's password changes, when their account is deleted, and when you turn the setting off. With the customer's permission the app receives their name, email address and orders; what the app does with them is covered by Vibresa's privacy notice. Tools > Export Personal Data includes the customer's random id and the apps they allowed (address, what each may see, when); Tools > Erase Personal Data signs every app out for that customer and removes the id, so an app they sign in to later sees a new id.

While Elementor's Maintenance or Coming soon mode, or WooCommerce's Coming soon mode for the whole site, is on, the plugin shares nothing it reads from your content and takes no Elementor forms.

== Changelog ==

= 0.7.1 =
* Changed: connecting your site again (pressing Connect and finishing on Vibresa) now signs every customer out of the app and forgets the apps set up for sign-in, as Disconnect does. Vibresa sets your app up again.
* Changed: only apps at an address on vibresa.com can be set up for Customer sign-in. A developer can allow another host with the vibresa_signin_client_host_suffixes filter. Your dashboard shows a notice when the list of apps changes.
* Changed: the one-time code of Connect now travels after the # of the link, which browsers do not send to servers, and it works for ten minutes instead of an hour.
* Changed: the check that a request from Vibresa is used only once, and the counting of every limit, are each a single database step, so requests that arrive at the same moment cannot slip past them.
* Changed: an app that signs with a key your site does not know makes it read the app's description at most once a minute, and failed sign-ins by an app are limited per IP address.
* Changed: a sign-in code can be used up only by the app it was given to.
* Changed: a customer's sign-in ends at the latest 180 days after they pressed Allow, even if the app keeps renewing it.
* Changed: on a multisite network, a customer removed from a site is signed out of that site's app.
* Changed: if WordPress sends its requests through a proxy (WP_PROXY_HOST), the app's description is not fetched through it, because the address check would not hold.
* Changed: /wp-json/vibresa/v1/info and /abilities no longer show the plugin's version.

= 0.7.0 =
* New: Tools > Export Personal Data and Erase Personal Data cover Customer sign-in. The export lists the apps a customer allowed and the id the app knows them by; the erase signs every app out for that customer and removes the id.
* New: while Customer sign-in is on, the suggested privacy policy text has a paragraph about it.
* Changed: on your site's "Sign out" page, the Sign out button takes one tap on a phone. It still does nothing for the first half second the page is shown, and a press the page did not see start still gets a second confirmation page.
* Changed: that page's script is printed through WordPress (wp_print_inline_script_tag).

= 0.6.0 =
* New: after a customer signs out inside the app, the app can offer to sign them out of your site too. Your site asks them first on its own page ("Sign out" or "Stay signed in"), signs them out only in that browser, and sends them back only to an address the app registered.

= 0.5.0 =
* New: the app can ask your site to have the customer type their password again, or to let them choose another account, before it signs them in, for example after they signed out inside the app. Your site tells the app when the customer last logged in.
* Changed: a password change ends a customer's sign-in whichever page it was made on, including WooCommerce's lost password form.
* Changed: the app now knows a customer by a random id your site makes for them, not by their WordPress user number. A customer who signed in with version 0.4.0 is seen by the app as a new customer once.
* Changed: Withdraw asks first. The link opens a page with a Withdraw button, and only the button withdraws.
* Changed: a sign-in code that was already used cannot be used to sign its customer out.
* Changed: sign-in limits are counted per customer and per app instead of per IP address, and requests that succeed are not held back by them. The filter for sites behind a proxy is now vibresa_chat_apps_client_ip (it was vibresa_client_ip).
* Changed: the app's public description is fetched only from a public address, IPv4 or IPv6, over a connection fixed to the address that was checked, and only up to 5 KB. This needs PHP's curl extension.
* Changed: after Allow or Cancel your site shows a short page that sends the browser back to the app.

= 0.4.0 =
* New: Customer sign-in. A customer can sign in to your app with their account on your site and see their own account and orders. Off until you turn it on.
* New: your site remembers a customer's Allow for an app; they can see and withdraw it on their profile or My account page.
* New: a Site Health check that shows where apps find your site's sign-in.
* Changed: with Customer sign-in on, the plugin fetches your app's public description from the app's own address. This is described under External services.

= 0.3.0 =
* The plugin is now called Vibresa Chat Apps.
* Tested with WordPress 7.1.
* Changed: the Elementor notice's script is loaded through WordPress's script queue.
* New: a section on the external service this plugin relies on.

= 0.2.0-beta =
* New: /wp-json/vibresa/v1/info, one public description of the site for Vibresa (no secrets).
* New: test mode. A signed request with "X-Vibresa-Test: 1" is checked like a real one and not run. Limited to 30 an hour per site.
* Changed: signature version v2. The test flag is part of the signed string, so a test request cannot be turned into a real one on the way. Version v1 is no longer accepted; reconnect the site after updating.
* New: Elementor Pro forms can be filled in from the chat (off until you turn it on).

= 0.1.0-beta =
* First prototype.
