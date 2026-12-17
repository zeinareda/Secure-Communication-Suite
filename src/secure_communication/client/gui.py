"""Tkinter client for accounts, key setup and encrypted messaging."""

import argparse
from functools import partial
from http.client import HTTPException
import math
from pathlib import Path
from queue import Empty, SimpleQueue
import re
import ssl
from threading import Thread
import time
import tkinter as tk
from tkinter import ttk

from Crypto.PublicKey import RSA

from . import cli, profile_keys
from .https_client import APIError, HTTPSClient
from ..crypto import block_cipher, public_key
from ..crypto.hashing import digest_message, verify_digest

NAVY = "#10263D"
TEAL = "#08796D"
MINT = "#70E4C9"
INK = "#132B42"
MUTED = "#52697F"
LINE = "#D7E1EB"
PAPER = "#F3F7FB"
WHITE = "#FFFFFF"
FONT = "Segoe UI"


def label(parent, text, size=11, color=INK, bold=False, **options):
    return tk.Label(
        parent, text=text, bg=parent["bg"], fg=color, bd=0, padx=0, pady=0,
        font=(FONT, size, "bold" if bold else "normal"), **options,
    )


def button(parent, text, command=None, *, bg=TEAL, fg=WHITE):
    return tk.Button(
        parent, text=text, command=command, font=(FONT, 11, "bold"),
        bg=bg if command else "#E4EBF1", fg=fg, disabledforeground="#607386",
        activebackground="#0B6059", activeforeground=WHITE, relief="flat",
        bd=0, padx=16, pady=7, highlightthickness=1, highlightcolor=MINT,
        highlightbackground=parent["bg"], cursor="hand2" if command else "arrow",
        state="normal" if command else "disabled",
    )


def field(parent, title, *, secret=False, value=None, enabled=True):
    label(parent, title, 10, bold=True).pack(anchor="w", pady=(12, 5))
    entry = tk.Entry(
        parent, textvariable=value, show="•" if secret else "", font=(FONT, 12),
        relief="flat", bg=WHITE, fg=INK, disabledbackground=PAPER,
        state="normal" if enabled else "disabled",
        highlightthickness=1, highlightbackground=LINE, highlightcolor=TEAL,
    )
    entry.pack(fill="x", ipady=6)
    return entry


def emblem(parent, *, inbox=False):
    """Draw a padlock or envelope with native canvas shapes."""
    c = tk.Canvas(parent, width=48, height=48, bg=parent["bg"], highlightthickness=0)
    c.create_oval(1, 1, 47, 47, fill="#DCF6F0" if inbox else MINT, outline="")
    if inbox:
        c.create_rectangle(11, 15, 37, 33, outline=TEAL, width=2)
        c.create_line(11, 16, 24, 25, 37, 16, fill=TEAL, width=2)
    else:
        c.create_arc(17, 10, 31, 28, start=0, extent=180, style="arc", outline=NAVY, width=3)
        c.create_rectangle(13, 19, 35, 35, fill=NAVY, outline="")
        c.create_line(24, 25, 24, 30, fill=MINT, width=3)
    return c


class SessionExpired(Exception):
    """The service no longer accepts this session."""


def run_worker(operation, args, results):
    """Keep exceptions and their potentially sensitive arguments off the UI."""
    try:
        results.put(operation(*args))
    except SessionExpired:
        results.put(SessionExpired)
    except Exception:
        # A failed worker must always release the controls, even on unexpected errors.
        results.put(None)


def authenticate(factory, register, username, password):
    """Run HTTPS off the Tk thread. Only return a client after successful login."""
    try:
        client = factory()
        if register:
            client.register(username, password)
            return None, None
        else:
            session = client.login(username, password)
            expires = session["expires_at"]
            if (not isinstance(session["token"], str) or not session["token"]
                    or type(expires) not in (int, float) or not math.isfinite(expires)):
                raise ValueError("Invalid session")
            return (client, expires), None
    except APIError as exc:
        message = {
            400: "Check your username and password format.",
            401: "Incorrect username or password.",
            409: "Username already registered. Sign in or choose another name.",
        }.get(exc.status, "Account request failed. Try again.")
    except FileNotFoundError:
        message = "Demo CA missing. Generate the certificates or check --ca."
    except ssl.SSLCertVerificationError:
        message = "Certificate verification failed. Check the CA and hostname."
    except ssl.SSLError:
        message = "TLS setup failed. Check the certificate files."
    except (OSError, HTTPException):
        message = "Cannot connect. Check the HTTPS server and port."
    except (ValueError, KeyError, TypeError, OverflowError):
        message = "Unexpected server response. Check the HTTPS service."
    return None, message


def setup_key(client, username, profile, passphrase, confirmed):
    """Reuse the CLI profile and publish only the public half of the key."""
    try:
        try:
            private_pem = profile_keys.load_key(username, passphrase, profile)
        except FileNotFoundError:
            if not confirmed:
                return None, "Confirm the passphrase to create a new key."
            # Avoid creating an unusable key in a second profile or on another PC.
            try:
                client.lookup_public_key(username)
            except APIError as exc:
                if exc.status != 404:
                    raise
            else:
                return None, "Key already registered. Restore the original encrypted profile."
            public_pem = profile_keys.create_key(username, passphrase, profile)
        else:
            public_pem = RSA.import_key(private_pem).public_key().export_key()
        fingerprint = digest_message(RSA.import_key(public_pem).export_key(format="DER")).hex()
    except FileExistsError:
        return None, "Another client created a key. Retry with its passphrase."
    except (ValueError, TypeError, IndexError):
        return None, "Invalid key file or incorrect passphrase. Check the original key."

    response = client.register_public_key(public_pem.decode("ascii"))
    if not isinstance(response, dict) or response.get("key_id") != fingerprint:
        return None, "Fingerprint mismatch. The server key could not be verified."
    return fingerprint, None


def publish_key(client, username, profile, passphrase, confirmed):
    """Keep key operations and network requests off the Tk thread."""
    fingerprint = None
    try:
        fingerprint, message = setup_key(client, username, profile, passphrase, confirmed)
    except APIError as exc:
        if exc.status == 401:
            raise SessionExpired from exc
        message = {
            409: "A different key is registered. Use the original profile.",
        }.get(exc.status, "Key setup failed. Retry with the same profile and passphrase.")
    except ssl.SSLCertVerificationError:
        message = "Certificate verification failed. Check the CA and hostname."
    except (OSError, HTTPException, ValueError):
        message = "Check the profile and server. Retry with the same passphrase."
    return fingerprint, message


def send_encrypted(client, sender, recipient, text):
    """Perform one delivery attempt without touching Tk or retrying a POST."""
    posting = False
    unconfirmed = "Delivery unconfirmed. Check the recipient's inbox before resending."
    try:
        record = client.lookup_public_key(recipient)
        # Reuse the CLI's fingerprint check and exact authenticated envelope format.
        envelope = cli._encrypt_for(sender, recipient, record, text)
        posting = True
        message_id = client.send_message(envelope)
        if type(message_id) is int and message_id > 0:
            return f"Sent message {message_id} to {recipient}.", True
        message = unconfirmed
    except APIError as exc:
        if exc.status == 401:
            raise SessionExpired from exc
        message = {
            403: "The server rejected the sender identity.",
            404: "Recipient or public key missing. Check the username and key setup.",
            409: "Recipient key changed. Verify the key before sending again.",
        }.get(exc.status, "The server rejected the request.")
    except ssl.SSLCertVerificationError:
        message = "Certificate verification failed. Check the CA and hostname."
    except (OSError, HTTPException):
        message = unconfirmed if posting else "Cannot reach the key directory. Check the server."
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        message = unconfirmed if posting else "Cannot verify the recipient key or encrypt the message."
    return message, False


def fetch_inbox(client, username):
    """Fetch envelopes without reading a key or exposing message bodies."""
    try:
        items = client.get_inbox()
        if any(envelope.header.recipient != username or type(mid) is not int or mid < 1
               for mid, envelope in items):
            raise ValueError("Invalid delivery")
    except APIError as exc:
        if exc.status == 401:
            raise SessionExpired from exc
        return None, "Could not load the inbox."
    except ssl.SSLCertVerificationError:
        return None, "Certificate verification failed. Check the CA and hostname."
    except (OSError, HTTPException):
        return None, "Cannot reach the server. Check the connection and refresh."
    except (ValueError, KeyError, TypeError, AttributeError, IndexError):
        return None, "Invalid inbox response. No messages loaded."
    else:
        return items, None


def decrypt_message(client, username, profile, passphrase, delivery):
    """Release text only after recipient, key, EAX tag and digest verification."""
    # Recheck the protected route before unlocking a cached delivery after a restart.
    items, error = fetch_inbox(client, username)
    if error:
        return None, error
    if delivery not in items:
        return None, "Delivery changed or unavailable. Refresh the inbox."
    _, envelope = delivery
    try:
        private = profile_keys.load_key(username, passphrase, profile)
    except FileNotFoundError:
        return None, "Private key missing. Open the original profile."
    except (OSError, ValueError):
        return None, "Cannot unlock the key. Check the file and passphrase."
    try:
        header = envelope.header
        der = RSA.import_key(private).public_key().export_key(format="DER")
        if header.recipient != username or header.recipient_key_id != digest_message(der).hex():
            raise ValueError("Recipient or key mismatch")
        key = public_key.decrypt_key(envelope.wrapped_key, private)
        payload = block_cipher.decrypt_payload(key, envelope)
        text = payload[32:]
        if not 1 <= len(text) <= 4096 or not verify_digest(text, payload[:32]):
            raise ValueError("Invalid message digest or size")
        return text.decode("utf-8"), None
    except (ValueError, TypeError, IndexError):
        return None, "Message verification failed. No text displayed."


class SuiteApp:
    PAGES = {
        "account": ("Account", "Choose how you want to access the suite."),
        "compose": ("Compose", "Send an encrypted message to one recipient."),
        "inbox": ("Inbox", "Review received messages and open a delivery."),
        "keys": ("Key setup", "Prepare a private key for receiving messages."),
    }

    def __init__(self, root, *, ca="local/tls/ca.pem", port=8443, profiles="local/profiles"):
        self.profiles = Path(profiles)
        self.fingerprint = None
        root.title("Secure Communication Suite")
        self.factory = partial(HTTPSClient, ca, port=port)
        self.client = None
        self.username = None
        self.busy = False
        self.expires_at = None
        self.expiry_timer = None
        self.poll_timer = None
        self.name = tk.StringVar(root)
        root.configure(bg=PAPER)
        root.geometry("960x660")
        root.minsize(800, 600)
        self.recipient = tk.StringVar(root)
        self.draft = ""
        self.editor = None
        self.deliveries = []
        self.page = None
        self.register = False

        rail = tk.Frame(root, bg=NAVY, padx=18, pady=26)
        rail.pack(side="left", fill="y")
        brand = tk.Frame(rail, bg=NAVY)
        brand.pack(fill="x", pady=(0, 40))
        emblem(brand).pack(side="left")
        label(brand, "Secure\nCommunication Suite", 11, WHITE, True,
              justify="left").pack(side="left", padx=(10, 4))
        self.nav = {}
        for name, (title, _) in self.PAGES.items():
            if name in ("account", "compose"):
                group = "ACCESS" if name == "account" else "WORKSPACE"
                label(rail, group, 9, "#A0B8CF", True).pack(anchor="w", padx=14, pady=(14, 6))
            item = button(rail, title, lambda key=name: self.show(key), bg=NAVY)
            item.configure(anchor="w")
            item.pack(fill="x", pady=2)
            self.nav[name] = item

        label(rail, f"https://localhost:{port}", 10, "#C0D3E5").pack(side="bottom", anchor="w")
        self.identity = label(rail, "", 11, MINT, True, wraplength=190, justify="left")
        self.identity.pack(side="bottom", anchor="w", pady=4)
        main = tk.Frame(root, bg=PAPER, padx=32, pady=26)
        main.pack(fill="both", expand=True)
        self.title = label(main, "", 23, bold=True)
        self.title.pack(anchor="w")
        self.subtitle = label(main, "", color=MUTED)
        self.subtitle.pack(anchor="w", pady=(4, 20))
        self.status = label(main, "", 10, MUTED, wraplength=480, justify="left")
        self.status.pack(side="bottom", anchor="w", pady=(14, 0))
        self.panel = tk.Frame(main, bg=WHITE, padx=26, pady=20,
                              highlightbackground=LINE, highlightthickness=1)
        self.panel.pack(fill="both", expand=True)
        self.panel.bind("<Destroy>", self.cancel_timers)
        self.show("account")

    def show(self, page):
        if self.busy or (page != "account" and self.client is None):
            return
        title, subtitle = self.PAGES[page]
        self.deliveries = []
        if self.editor is not None:
            self.draft = self.editor.get("1.0", "end-1c")
            self.editor = None
        for widget in self.panel.winfo_children():
            widget.destroy()
        self.page = page
        self.identity.configure(text=f"Signed in as {self.username}" if self.client else "Signed out")
        self.status.configure(text="Use Sign out to switch accounts." if self.client else
                              "Sign in to open the workspace.", fg=MUTED)
        for name, item in self.nav.items():
            active = name == page
            item.configure(state="normal" if self.client or name == "account" else "disabled")
            item.configure(bg="#21445C" if active else NAVY, fg=MINT if active else WHITE)
        self.title.configure(text=title)
        self.subtitle.configure(text=subtitle)
        views = {"account": self.account, "compose": self.compose,
                 "inbox": self.inbox, "keys": self.keys}
        views[page]()

    def select_mode(self, register):
        self.register = register
        self.show("account")

    def account(self):
        if self.client:
            label(self.panel, "Signed in", 14, bold=True).pack(anchor="w")
            label(self.panel, self.username, 12, TEAL).pack(anchor="w", pady=8)
            button(self.panel, "Sign out", self.sign_out).pack(anchor="w", pady=16)
            return
        tabs = tk.Frame(self.panel, bg=WHITE)
        tabs.pack(fill="x", pady=(0, 6))
        self.tabs = {}
        for mode, title in enumerate(("Login", "Register")):
            active = self.register == mode
            tab = button(tabs, title, lambda m=mode: self.select_mode(m),
                         bg=TEAL if active else PAPER, fg=WHITE if active else MUTED)
            tab.pack(side="left", fill="x", expand=True)
            self.tabs[mode] = tab
        self.user_entry = field(self.panel, "Username", value=self.name)
        self.password = field(self.panel, "Account password", secret=True)
        self.inputs = [self.user_entry, self.password]
        if self.register:
            self.inputs.append(field(self.panel, "Confirm account password", secret=True))
        self.submit = button(self.panel, "Create account" if self.register else "Sign in",
                             self.submit_account)
        self.submit.pack(fill="x", pady=(18, 6))
        for entry in self.inputs:
            entry.bind("<Return>", lambda event: self.submit_account())
        (self.password if self.name.get() else self.user_entry).focus_set()

    def cancel_timers(self, event=None):
        for timer in (self.expiry_timer, self.poll_timer):
            if timer is not None:
                self.panel.after_cancel(timer)
        self.expiry_timer = self.poll_timer = None

    def check_expiry(self):
        self.expiry_timer = None
        remaining = self.expires_at - time.time()
        if remaining <= 0:
            self.expire_session()
            return True
        delay = math.ceil(min(remaining, 60) * 1000)
        self.expiry_timer = self.panel.after(delay, self.check_expiry)
        return False

    def expire_session(self):
        self.sign_out()
        self.status.configure(text="Session expired. Sign in again.", fg="#AD3030")

    def run_task(self, operation, finish, *args):
        if self.expires_at is not None and time.time() >= self.expires_at:
            self.expire_session()
            return
        # A separate queue prevents late results from reaching another account.
        results = SimpleQueue()
        Thread(target=run_worker, args=(operation, args, results), daemon=True).start()
        self.poll_timer = self.panel.after(40, self.poll_task, results, finish)

    def poll_task(self, results, finish):
        self.poll_timer = None
        try:
            result = results.get_nowait()
        except Empty:
            self.poll_timer = self.panel.after(40, self.poll_task, results, finish)
            return
        self.busy = False
        if result is SessionExpired or (self.expires_at is not None and time.time() >= self.expires_at):
            self.expire_session()
        elif result is None:
            # Rebuild the page without triggering an automatic inbox retry.
            self.show("account" if self.page == "inbox" else self.page)
            self.status.configure(text="Operation failed. Check the result before retrying.", fg="#AD3030")
        else:
            finish(*result)

    def sign_out(self):
        # The API has no logout route. Drop the client that holds the bearer token.
        self.cancel_timers()
        self.busy = False
        self.expires_at = None
        self.client = self.username = None
        self.fingerprint = None
        self.name.set("")
        self.recipient.set("")
        self.editor = None  # Don't restore a previous user's draft during navigation.
        self.draft = ""
        self.show("account")

    def submit_account(self):
        if self.busy:
            return
        username = self.name.get().strip()
        password = self.password.get()
        if not re.fullmatch(r"[a-z0-9_]{3,32}", username):
            self.status.configure(text="Use 3–32 lowercase letters, digits or underscores.", fg="#AD3030")
            return
        if not password:
            self.status.configure(text="Enter an account password.", fg="#AD3030")
            return
        if self.register and password != self.inputs[-1].get():
            self.status.configure(text="Passwords do not match.", fg="#AD3030")
            return
        self.name.set(username)
        for entry in self.inputs[1:]:
            entry.delete(0, "end")
        self.busy = True
        for widget in [*self.inputs, *self.tabs.values(), self.submit, self.nav["account"]]:
            widget.configure(state="disabled")
        self.status.configure(text="Creating account…" if self.register else "Signing in…", fg=MUTED)
        self.run_task(authenticate, self.finish_account,
                      self.factory, self.register, username, password)

    def finish_account(self, session, message):
        self.busy = False
        if session is not None:
            self.client, self.expires_at = session
            if self.check_expiry():
                return
            self.username = self.name.get()
            self.show("compose")
        else:
            created = message is None
            if created:
                self.register = False
                message = "Account created. Sign in with your password."
            self.show("account")
            self.status.configure(text=message, fg=TEAL if created else "#AD3030")

    def compose(self):
        self.recipient_entry = field(self.panel, "Recipient username", value=self.recipient)
        label(self.panel, "Message", 10, bold=True).pack(anchor="w", pady=(16, 6))
        self.editor = tk.Text(self.panel, font=(FONT, 12), fg=INK, bg=WHITE,
                              wrap="word", height=4, width=1, padx=10, pady=8,
                              relief="flat", highlightthickness=1,
                              highlightbackground=LINE, highlightcolor=TEAL)
        self.editor.insert("1.0", self.draft)
        self.editor.bind("<Tab>", self.leave_editor)
        self.editor.pack(fill="both", expand=True)
        bar = tk.Frame(self.panel, bg=WHITE)
        bar.pack(fill="x", pady=(16, 0))
        self.counter = label(bar, "", 10, MUTED)
        self.counter.pack(side="left")
        self.send_button = button(bar, "Encrypt & send", self.submit_message)
        self.send_button.pack(side="right")
        self.editor.bind("<<Modified>>", self.update_count)
        self.update_count()
        self.status.configure(text="The recipient must have a registered public key.")

    def update_count(self, event=None):
        if event is not None and not self.editor.edit_modified():
            return
        size = len(self.editor.get("1.0", "end-1c").encode("utf-8"))
        self.counter.configure(text=f"{size:,} / 4,096 UTF-8 bytes",
                               fg="#AD3030" if size > 4096 else MUTED)
        self.editor.edit_modified(False)

    def submit_message(self):
        if self.busy or self.client is None or self.page != "compose":
            return
        recipient = self.recipient.get().strip()
        text = self.editor.get("1.0", "end-1c").encode("utf-8")
        if not re.fullmatch(r"[a-z0-9_]{3,32}", recipient):
            self.status.configure(text="Use 3–32 lowercase letters, digits or underscores for the recipient.",
                                  fg="#AD3030")
            return
        if not 1 <= len(text) <= 4096:
            self.status.configure(text="Enter 1–4,096 UTF-8 bytes of message text.", fg="#AD3030")
            return
        self.busy = True
        self.recipient.set(recipient)
        for widget in (self.recipient_entry, self.editor, self.send_button, *self.nav.values()):
            widget.configure(state="disabled")
        self.status.configure(text="Checking the recipient key, encrypting and sending…", fg=MUTED)
        self.run_task(send_encrypted, self.finish_message,
                      self.client, self.username, recipient, text)

    def finish_message(self, message, sent):
        if sent:
            self.editor = None
            self.draft = ""
        self.show("compose")
        self.editor.focus_set()
        self.status.configure(text=message, fg=TEAL if sent else "#AD3030")

    @staticmethod
    def leave_editor(event):
        event.widget.tk_focusNext().focus_set()
        return "break"

    def inbox(self):
        bar = tk.Frame(self.panel, bg=WHITE)
        bar.pack(fill="x")
        label(bar, "Received messages", 13, bold=True).pack(side="left")
        self.refresh = button(bar, "Refresh", lambda: self.show("inbox"))
        self.refresh.pack(side="right")
        self.mail = tk.Frame(self.panel, bg=WHITE)
        self.mail.pack(fill="both", expand=True)
        self.set_inbox_busy(True)
        self.status.configure(text="Loading encrypted messages…")
        self.run_task(fetch_inbox, self.finish_inbox,
                      self.client, self.username)

    def set_inbox_busy(self, busy):
        self.busy = busy
        for item in (*self.nav.values(), self.refresh):
            item.configure(state="disabled" if busy else "normal")

    def finish_inbox(self, items, error):
        self.set_inbox_busy(False)
        if not items:
            empty = tk.Frame(self.mail, bg=WHITE)
            empty.pack(expand=True)
            emblem(empty, inbox=True).pack()
            label(empty, "Inbox unavailable" if error else "Inbox is empty.",
                  14, bold=True).pack(pady=10)
            button(empty, "Compose a message", lambda: self.show("compose")).pack(pady=8)
            self.status.configure(text=error or "Refresh to check for new messages.",
                                  fg="#AD3030" if error else MUTED)
            return
        self.deliveries = list(reversed(items))
        choices = [f"#{mid}   ·   From {env.header.sender}" for mid, env in self.deliveries]
        self.picker = ttk.Combobox(self.mail, values=choices, state="readonly", font=(FONT, 11))
        self.picker.pack(fill="x", pady=(12, 0), ipady=4)
        self.picker.current(0)
        self.picker.bind("<<ComboboxSelected>>", self.hide_message)
        self.unlock = field(self.mail, "Private-key passphrase", secret=True)
        self.unlock.bind("<Return>", lambda event: self.submit_decryption())
        actions = tk.Frame(self.mail, bg=WHITE)
        actions.pack(fill="x", pady=10)
        self.decrypt = button(actions, "Decrypt", self.submit_decryption)
        self.decrypt.pack(side="left")
        self.hide = button(actions, "Hide message", self.hide_message, bg=PAPER, fg=TEAL)
        self.hide.pack(side="right")
        self.body = tk.Text(self.mail, height=3, width=1, wrap="word", state="disabled",
                            font=(FONT, 12), bg=PAPER, fg=INK, bd=0, padx=10, pady=8)
        scroll = ttk.Scrollbar(self.mail, command=self.body.yview)
        scroll.pack(side="right", fill="y")
        self.body.configure(yscrollcommand=scroll.set)
        self.body.pack(fill="both", expand=True)
        self.hide_message()

    def display_body(self, text):
        self.body.configure(state="normal")
        self.body.delete("1.0", "end")
        self.body.insert("1.0", text)
        self.body.configure(state="disabled")

    def hide_message(self, event=None):
        self.display_body("")
        self.unlock.delete(0, "end")
        self.status.configure(text="Select a message and unlock it with your local key.", fg=MUTED)
        self.unlock.focus_set()

    def submit_decryption(self):
        if self.busy or not self.deliveries:
            return
        secret = self.unlock.get()
        self.hide_message()
        if not secret:
            self.status.configure(text="Enter your private-key passphrase.", fg="#AD3030")
            return
        delivery = self.deliveries[self.picker.current()]
        self.set_inbox_busy(True)
        for item in (self.picker, self.unlock, self.decrypt, self.hide):
            item.configure(state="disabled")
        self.status.configure(text="Checking the session and decrypting locally…")
        profile = self.profiles / f"user-{self.username}"
        self.run_task(decrypt_message, self.finish_decryption,
                      self.client, self.username, profile, secret, delivery)

    def finish_decryption(self, text, error):
        self.set_inbox_busy(False)
        self.picker.configure(state="readonly")
        for item in (self.unlock, self.decrypt, self.hide):
            item.configure(state="normal")
        if error:
            self.status.configure(text=error, fg="#AD3030")
            self.unlock.focus_set()
        else:
            self.display_body(text)
            self.status.configure(text="Message decrypted and integrity verified.", fg=TEAL)

    def keys(self):
        label(self.panel, "RSA-3072 key pair", 14, bold=True).pack(anchor="w")
        label(self.panel, "Your private key stays encrypted on this device.\n"
              "For an existing key, enter its original passphrase.",
              10, MUTED, justify="left").pack(anchor="w", pady=(4, 6))
        self.passphrase = field(self.panel, "Private-key passphrase", secret=True)
        self.confirm = field(self.panel, "Confirm passphrase (new keys only)", secret=True)
        self.key_button = button(self.panel, "Set up key", self.submit_key)
        self.key_button.pack(anchor="e", pady=12)
        for entry in (self.passphrase, self.confirm):
            entry.bind("<Return>", lambda event: self.submit_key())
        self.passphrase.focus_set()
        if self.fingerprint:
            label(self.panel, "Verified public key · SHA-256", 10, TEAL, True).pack(anchor="w")
            label(self.panel, self.fingerprint, 10, MUTED, wraplength=380,
                  justify="left").pack(anchor="w")
        self.status.configure(text="Only your public key is sent to the directory.")

    def submit_key(self):
        if self.busy or self.client is None or self.page != "keys":
            return
        secret = self.passphrase.get()
        confirmation = self.confirm.get()
        if not secret or (confirmation and confirmation != secret):
            message = "Enter a private-key passphrase." if not secret else "Passphrases do not match."
            self.status.configure(text=message, fg="#AD3030")
            return
        self.busy = True
        for entry in (self.passphrase, self.confirm):
            entry.delete(0, "end")
        for widget in (self.passphrase, self.confirm, self.key_button, *self.nav.values()):
            widget.configure(state="disabled")
        self.status.configure(text="Preparing your key and verifying registration…", fg=MUTED)
        profile = self.profiles / f"user-{self.username}"
        self.run_task(publish_key, self.finish_key,
                      self.client, self.username, profile, secret, bool(confirmation))

    def finish_key(self, fingerprint, error):
        self.fingerprint = fingerprint
        self.show("keys")
        self.status.configure(text=error or "Public key registered and verified.",
                              fg="#AD3030" if error else TEAL)


def main():
    parser = argparse.ArgumentParser(description="Secure Communication Suite GUI")
    parser.add_argument("--ca", default="local/tls/ca.pem")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--profiles", type=Path, default=Path("local/profiles"))
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    root = tk.Tk()
    SuiteApp(root, ca=args.ca, port=args.port, profiles=args.profiles)
    root.mainloop()


if __name__ == "__main__":
    main()
