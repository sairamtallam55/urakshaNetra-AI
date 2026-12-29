import type { AppLanguage } from '../types';

export const LANG_LABELS: Record<AppLanguage, string> = {
  en: 'English',
  te: 'తెలుగు (Telugu)',
  hi: 'हिन्दी (Hindi)',
};

export const SAMPLE_SCANS = [
  {
    id: 'otp_kyc',
    label: 'SBI KYC / OTP Phish',
    type: 'message' as const,
    text: 'URGENT: Dear customer, your SBI YONO account will be blocked within 2 hours due to expired KYC. Update immediately at http://sbi-kyc-verify.example.xyz/login and share your OTP 492810 to avoid suspension.',
  },
  {
    id: 'job_scam',
    label: 'Telegram Job Offer',
    type: 'email' as const,
    text: 'From: hr-onboarding-india@gmail.com\nCongratulations! You are selected for a part-time role earning ₹5,000 daily by rating hotels on Telegram. Pay a refundable ₹1,500 registration fee via UPI immediately to start.',
  },
  {
    id: 'digital_arrest',
    label: 'Digital Arrest Threat',
    type: 'message' as const,
    text: 'CBI Cyber Cell Notice: A parcel linked to your Aadhaar 4321 8765 1098 has been seized by Customs. An arrest warrant is pending. Stay on video call immediately and transfer funds for verification.',
  },
  {
    id: 'safe_college',
    label: 'College Notice (Benign)',
    type: 'message' as const,
    text: 'Reminder from CSE Department: The final-year hackathon review starts tomorrow at 10:00 AM in Seminar Hall 2. Please bring your laptop and student ID card.',
  },
];

export const UI_COPY: Record<
  AppLanguage,
  {
    heroTitle: string;
    heroSubtitle: string;
    getStarted: string;
    userLogin: string;
    adminLogin: string;
    analyzeBtn: string;
    copilotGreeting: string;
    copilotPlaceholder: string;
  }
> = {
  en: {
    heroTitle: 'Investigate suspicious messages before you click, pay, or share.',
    heroSubtitle:
      'SurakshaNetra AI coordinates five specialized agents, static URL inspection, MCP threat-intelligence tools, and official Indian cyber-safety guidance to explain risk without ever opening dangerous links.',
    getStarted: 'Get Started',
    userLogin: 'User Login',
    adminLogin: 'Admin Login',
    analyzeBtn: 'Run Investigation',
    copilotGreeting:
      'Ask me about phishing warning signs, OTP/UPI safety, suspicious job offers, or how to report fraud to 1930 and cybercrime.gov.in.',
    copilotPlaceholder: 'Ask a cyber safety question...',
  },
  te: {
    heroTitle: 'క్లిక్ చేయడానికి, చెల్లించడానికి లేదా షేర్ చేయడానికి ముందే అనుమానాస్పద సందేశాలను పరిశీలించండి.',
    heroSubtitle:
      'సురక్షనేత్ర AI ఐదు ప్రత్యేక AI ఏజెంట్లు, సేఫ్ URL తనిఖీ, MCP థ్రెట్ ఇంటెలిజెన్స్ మరియు అధికారిక సైబర్ భద్రతా మార్గదర్శకాలతో రిస్క్ స్కోర్‌ను స్పష్టంగా వివరిస్తుంది.',
    getStarted: 'ప్రారంభించండి',
    userLogin: 'యూజర్ లాగిన్',
    adminLogin: 'అడ్మిన్ లాగిన్',
    analyzeBtn: 'పరిశోధన ప్రారంభించండి',
    copilotGreeting:
      'ఫిషింగ్ హెచ్చరిక సంకేతాలు, OTP/UPI భద్రత, నకిలీ ఉద్యోగ ఆఫర్లు లేదా 1930 / cybercrime.gov.in లో ఫిర్యాదు చేయడం గురించి అడగండి.',
    copilotPlaceholder: 'సైబర్ భద్రతా ప్రశ్న అడగండి...',
  },
  hi: {
    heroTitle: 'क्लिक करने, भुगतान करने या जानकारी साझा करने से पहले संदिग्ध संदेशों की जांच करें।',
    heroSubtitle:
      'सुरक्षानेत्र AI पांच विशेष एजेंटों, सुरक्षित URL विश्लेषण, MCP थ्रेट इंटेलिजेंस और आधिकारिक साइबर सुरक्षा मार्गदर्शन के साथ जोखिम का स्पष्ट कारण बताता है।',
    getStarted: 'शुरू करें',
    userLogin: 'यूज़र लॉगिन',
    adminLogin: 'एडमिन लॉगिन',
    analyzeBtn: 'जांच चलाएं',
    copilotGreeting:
      'फ़िशिंग संकेतों, OTP/UPI सुरक्षा, संदिग्ध नौकरी प्रस्तावों या 1930 और cybercrime.gov.in पर शिकायत दर्ज करने के बारे में पूछें।',
    copilotPlaceholder: 'साइबर सुरक्षा प्रश्न पूछें...',
  },
};
