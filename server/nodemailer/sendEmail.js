import nodemailer from "nodemailer";

function fetchTransporter() {
  const required = [
    "SMTP_HOST",
    "SMTP_PORT",
    "SMTP_PASS",
    "SMTP_FROM",
    "SMTP_USER",
  ];

  for (let i = 0; i < required.length; i++) {
    if (!process.env[required[i]]) {
      throw new Error(`${required[i]} is missing from .env`);
    }
  }

  let transporter;

  try {
    transporter = nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT),
      secure: process.env.SMTP_SECURE === "true",
      auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS,
      },
    });
  } catch (e) {
    throw new Error(`Failed to create transporter: ${e.message}`);
  }

  return transporter;
}

export async function sendEmail(recipient, subject, text) {
  const transporter = fetchTransporter();

  if (
    !recipient ||
    (typeof recipient !== "string" && !Array.isArray(recipient))
  ) {
    throw new Error(
      "Recipient must be a non-empty string or an array of strings",
    );
  }

  if (!subject || typeof subject !== "string" || subject.trim().length === 0) {
    throw new Error("Subject must be a non-empty string");
  }

  if (!text || typeof text !== "string" || text.trim().length === 0) {
    throw new Error("Text must be a non-empty string");
  }

  try {
    await transporter.verify();

    await transporter.sendMail({
      from: process.env.SMTP_FROM,
      bcc: recipient, // using bcc so that other uers cant see email addresses (emails are sent in batch)
      subject: subject.trim(),
      text: text.trim(),
    });
  } catch (e) {
    throw new Error(`Email failed to send: ${e.message}`);
  }
}

export default sendEmail;
