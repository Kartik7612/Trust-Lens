import type { InputChannel } from '../types/scam';

export interface SampleScenario {
  id: string;
  label: string;
  channel: InputChannel;
  sender?: string;
  subject?: string;
  url?: string;
  content: string;
  description: string;
}

export const SAMPLE_SCENARIOS: SampleScenario[] = [
  {
    id: 'bank-sms',
    label: 'Bank Lockout SMS',
    channel: 'message',
    content:
      'CHASE SECURITY ALERT: Unusual wire attempt of $2,480.00 detected. Your online access has been temporarily suspended. Verify your identity within 2 hours to prevent permanent closure: https://chase.com.verify-alert-desk.top/unlock',
    description: 'Urgent bank impersonation using a deceptive lookalike subdomain.',
  },
  {
    id: 'ceo-giftcards',
    label: 'Executive Gift Card Email',
    channel: 'email',
    sender: 'Marcus Vance (CEO) <ceo.office.urgent92@gmail.com>',
    subject: 'Confidential task - need quick help before my board call',
    content:
      'Hi, are you at your desk? I am stuck in an investor meeting and cannot take calls. I need you to purchase 5 Apple Gift Cards ($100 each) for a client appreciation surprise right away. Please email me photos of the redemption codes as soon as you get them. Keep this confidential for now, I will reimburse you this afternoon.',
    description: 'Classic Business Email Compromise relying on authority and secrecy.',
  },
  {
    id: 'parcel-url',
    label: 'Delivery Fee URL',
    channel: 'url',
    url: 'http://usps-redelivery-fee.click/track?pkg=9400111899223',
    content:
      'Received this link via text saying my package is held at customs and needs a $2.99 redelivery fee paid by credit card tonight.',
    description: 'High-abuse TLD lookalike site designed to harvest payment cards.',
  },
  {
    id: 'crypto-offer',
    label: 'Fake Giveaway Offer',
    channel: 'message',
    content:
      'CONGRATULATIONS! Your wallet address was selected for the Official ETH Foundation 2026 Community Airdrop (4.5 ETH). Claim window closes in 15 minutes! Connect your wallet and enter your 12-word recovery phrase to verify ownership at https://eth-airdrop-claim.vip/connect',
    description: 'Too-good-to-be-true giveaway attempting to steal wallet recovery phrases.',
  },
  {
    id: 'legit-2fa',
    label: 'Genuine Security Notice',
    channel: 'email',
    sender: 'GitHub <noreply@github.com>',
    subject: '[GitHub] A new passkey was added to your account',
    content:
      'Hey there, a new passkey named "MacBook Pro" was added to your GitHub account on December 5, 2026. If this was you, no further action is needed. If you did not make this change, open github.com directly in your browser, go to Settings > Password and authentication, and review your active sessions. GitHub Support will never ask for your password or 2FA codes.',
    description: 'Control sample: legitimate transactional security notification.',
  },
];

export interface ScamPatternGuide {
  id: string;
  name: string;
  frequency: string;
  summary: string;
  warningSigns: string[];
  tactics: string[];
  whatToDo: string;
}

export const SCAM_PATTERNS: ScamPatternGuide[] = [
  {
    id: 'credential-phishing',
    name: 'Credential & Bank Phishing',
    frequency: 'Very High',
    summary:
      'Messages or emails pretending to be your bank, email provider, or cloud account claiming unauthorized activity or an urgent suspension.',
    warningSigns: [
      'Links using lookalike domains (paypa1, chase.com.verify.top) or URL shorteners',
      'Countdown deadlines ("verify within 2 hours") designed to bypass scrutiny',
      'Requests for one-time passcodes (OTP), PINs, or full card details',
    ],
    tactics: ['Fear of Financial Loss', 'Manufactured Urgency'],
    whatToDo:
      'Close the message and open the official app or type the organization’s real web address yourself.',
  },
  {
    id: 'bec-impersonation',
    name: 'Executive & Coworker Impersonation',
    frequency: 'High',
    summary:
      'Attackers pose as a boss, vendor, or family member using a free webmail address or slightly altered domain, asking for urgent favors or wire changes.',
    warningSigns: [
      'Display name matches your manager, but actual email address is an unrelated Gmail/Outlook account',
      'Requests to keep the task secret or avoid phone verification ("stuck in a meeting")',
      'Pressure to buy gift cards, send wire transfers, or change payroll direct deposit',
    ],
    tactics: ['Authority Pressure', 'Isolation & Secrecy'],
    whatToDo:
      'Verify via a separate trusted channel — call their known phone number or message them in your internal Slack/Teams.',
  },
  {
    id: 'fake-offers',
    name: 'Fake Giveaways, Jobs & Investment Offers',
    frequency: 'High',
    summary:
      'Unsolicited prizes, remote job offers with instant equipment checks, or guaranteed-return crypto schemes that demand upfront fees or sensitive keys.',
    warningSigns: [
      'Guaranteed high returns or prizes from contests you never entered',
      'Asked to pay a "tax", "shipping fee", or "verification deposit" via crypto, Zelle, or gift cards',
      'Asked for a wallet seed phrase or remote-access software installation',
    ],
    tactics: ['Scarcity & Greed', 'Reciprocity Trap'],
    whatToDo:
      'Legitimate giveaways and employers never require you to pay fees or share wallet recovery phrases to receive money.',
  },
  {
    id: 'tech-support',
    name: 'Fake Tech Support & Scareware Alerts',
    frequency: 'Moderate',
    summary:
      'Full-screen browser warnings or unsolicited texts claiming your computer is infected or your subscription auto-renewed for hundreds of dollars.',
    warningSigns: [
      'Loud pop-ups claiming your device is locked with a toll-free support number',
      'Invoices for $399–$899 Geek Squad / Norton / McAfee renewals from generic Gmail accounts',
      'Instructions to install remote desktop tools like AnyDesk, TeamViewer, or UltraViewer',
    ],
    tactics: ['Panic Induction', 'False Technical Authority'],
    whatToDo:
      'Close the browser tab (force-quit if needed). Never call phone numbers shown inside browser pop-ups or invoice emails.',
  },
  {
    id: 'smishing-delivery',
    name: 'Parcel Delivery & Toll Fee Smishing',
    frequency: 'Very High',
    summary:
      'Mass text messages claiming a USPS, FedEx, DHL, or highway toll bill is unpaid and threatening package return or license suspension.',
    warningSigns: [
      'Sent from an international number or random email address via SMS',
      'Uses cheap disposable TLDs (.click, .top, .xyz, .icu) instead of usps.com or fedex.com',
      'Asks for a small $1–$5 fee to capture your full credit card and billing details',
    ],
    tactics: ['Minor Friction Bait', 'Time Pressure'],
    whatToDo:
      'Check tracking directly on the carrier’s official website using the tracking number provided by the merchant.',
  },
];

export const SAFETY_CHECKLIST_SECTIONS = [
  {
    title: 'Before You Click or Reply',
    items: [
      {
        heading: 'Inspect the true registered domain',
        detail:
          'Read domains right-to-left before the first single slash. In "chase.com.verify-alert.top", the real website owner is "verify-alert.top", not Chase.',
      },
      {
        heading: 'Pause on artificial urgency',
        detail:
          'Scammers compress your decision window ("within 2 hours", "final legal notice") so you react emotionally instead of verifying.',
      },
      {
        heading: 'Verify out-of-band',
        detail:
          'Never use phone numbers or links inside the suspicious message. Look up the official number on the back of your card or type the official domain manually.',
      },
      {
        heading: 'Watch payment method red flags',
        detail:
          'Requests for gift cards, cryptocurrency transfers, wire transfers, or peer-to-peer apps from strangers or "official agencies" are virtually always scams.',
      },
    ],
  },
  {
    title: 'If You Already Clicked or Shared Information',
    items: [
      {
        heading: 'Entered a password',
        detail:
          'Immediately change that password on the real site, change any other accounts that reused it, and turn on app-based or passkey two-factor authentication.',
      },
      {
        heading: 'Shared bank, card, or SSN details',
        detail:
          'Call your bank’s fraud department using the number on your physical card to freeze/replace the card, and place a free credit freeze at Equifax, Experian, and TransUnion.',
      },
      {
        heading: 'Installed remote-access software',
        detail:
          'Disconnect the device from Wi-Fi immediately, uninstall the remote tool (AnyDesk/TeamViewer), run a full security scan, and check financial accounts from a separate clean device.',
      },
      {
        heading: 'Only clicked the link (entered nothing)',
        detail:
          'Closing the tab without submitting data or downloading files is usually low risk on up-to-date phones and browsers. Clear browser cache and ensure your OS is updated.',
      },
    ],
  },
];
