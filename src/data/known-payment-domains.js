// ShieldGuard — Known payment / merchant domains
// If a page has card input fields and the domain is in this list, it's legitimate.
// This prevents flagging genuine checkout pages.

const KNOWN_PAYMENT_DOMAINS = {
  // Payment processors & gateways
  "paypal.com": true,
  "stripe.com": true,
  "js.stripe.com": true,
  "checkout.stripe.com": true,
  "square.com": true,
  "squareup.com": true,
  "braintreepayments.com": true,
  "braintreegateway.com": true,
  "adyen.com": true,
  "checkout.com": true,
  "worldpay.com": true,
  "2checkout.com": true,
  "authorize.net": true,
  "cybersource.com": true,
  "razorpay.com": true,
  "payu.com": true,
  "payumoney.com": true,
  "ccavenue.com": true,
  "instamojo.com": true,
  "billdesk.com": true,
  "paytm.com": true,
  "phonepe.com": true,
  "klarna.com": true,
  "afterpay.com": true,
  "affirm.com": true,
  "sezzle.com": true,
  "clearpay.com": true,

  // Major e-commerce (legitimate card collection)
  "amazon.com": true,
  "amazon.co.uk": true,
  "amazon.de": true,
  "amazon.in": true,
  "amazon.co.jp": true,
  "amazon.fr": true,
  "amazon.ca": true,
  "ebay.com": true,
  "walmart.com": true,
  "target.com": true,
  "bestbuy.com": true,
  "costco.com": true,
  "homedepot.com": true,
  "lowes.com": true,
  "macys.com": true,
  "nordstrom.com": true,
  "newegg.com": true,
  "zappos.com": true,
  "wayfair.com": true,
  "etsy.com": true,
  "shopify.com": true,
  "myshopify.com": true,
  "aliexpress.com": true,
  "alibaba.com": true,
  "flipkart.com": true,
  "myntra.com": true,
  "ajio.com": true,
  "nykaa.com": true,
  "meesho.com": true,

  // Subscription services
  "netflix.com": true,
  "spotify.com": true,
  "hulu.com": true,
  "disneyplus.com": true,
  "hbomax.com": true,
  "max.com": true,
  "apple.com": true,
  "youtube.com": true,

  // Travel booking
  "booking.com": true,
  "airbnb.com": true,
  "expedia.com": true,
  "hotels.com": true,
  "kayak.com": true,
  "agoda.com": true,

  // Food delivery
  "doordash.com": true,
  "ubereats.com": true,
  "grubhub.com": true,
  "swiggy.com": true,
  "zomato.com": true,

  // Digital services
  "steampowered.com": true,
  "store.steampowered.com": true,
  "epicgames.com": true,
  "playstation.com": true,
  "xbox.com": true,
  "nintendo.com": true,
  "adobe.com": true,
  "figma.com": true,
  "canva.com": true,
  "notion.so": true,

  // Cloud / hosting
  "aws.amazon.com": true,
  "cloud.google.com": true,
  "azure.com": true,
  "digitalocean.com": true,
  "heroku.com": true,
  "vercel.com": true,
  "netlify.com": true,
};

Object.freeze(KNOWN_PAYMENT_DOMAINS);

export default KNOWN_PAYMENT_DOMAINS;
