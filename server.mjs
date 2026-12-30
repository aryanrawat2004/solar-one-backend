import { createServer } from "node:http";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { pathToFileURL } from "node:url";

const apiPrefix = "/api/solar-one";
const sessionName = "solar_one_session";
const applications = "/rest/v1/solar_one_applications";
const documentsTable = "/rest/v1/solar_one_documents";
const projection = "id,full_name,phone,position,submitted_at";
const bodyLimit = 8192;
const photoLimit = 2 * 1024 * 1024;
const documentLimit = 3 * 1024 * 1024;
const applicationPath = /^\/api\/solar-one\/applications\/([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})(\/photo)?$/i;
const documentPath = /^\/api\/solar-one\/applications\/([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})\/documents\/(marksheet_10|marksheet_12|aadhaar_front|aadhaar_back|pan_card|other_[0-9a-f]{64})$/i;
const pngSignature = Buffer.from("89504e470d0a1a0a", "hex");
const pdfSignature = Buffer.from("%PDF-", "ascii");
const uploadTokens = new Map();
const requiredFields = { first: 1, last: 1, full_name: 2, gender: 1, birth_date: 10, marital_status: 1, blood_group: 1, phone: 7, position: 2 };
const nameFields = ["first", "middle", "last", "full_name", "emergency_name", "account_holder"];
const namePattern = /^[\p{L}\p{M}][\p{L}\p{M}\s.'-]*$/u;
const optionalFields = [
  "middle", "email", "address", "emergency_name", "emergency_phone", "department",
  "branch", "joining_date", "aadhaar", "pan", "uan", "esic", "bank_name", "account_holder",
  "account_number", "ifsc", "qualification", "institution", "previous_employer", "experience",
];

class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function reply(response, status, payload, cookie) {
  response.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...(cookie ? { "Set-Cookie": cookie } : {}),
  });
  response.end(JSON.stringify(payload));
}

async function readBody(request, limit) {
  const chunks = [];
  let length = 0;
  for await (const chunk of request.iterator({ destroyOnReturn: false })) {
    length += chunk.length;
    if (length > limit) {
      request.resume();
      throw new ApiError(413, "The request is too large.");
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, length);
}

function jsonObject(input) {
  try {
    const value = JSON.parse(input);
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error();
    return value;
  } catch {
    throw new ApiError(400, "Send a valid JSON object.");
  }
}

async function jsonBody(request) {
  if (request.headers["content-type"]?.split(";")[0].trim() !== "application/json") {
    throw new ApiError(415, "Send a JSON request.");
  }
  return jsonObject((await readBody(request, bodyLimit)).toString("utf8"));
}

function field(value, min, max) {
  if (typeof value !== "string") return "";
  const trimmed = value.trim();
  return trimmed.length >= min && trimmed.length <= max ? trimmed : "";
}

function validToken(value) {
  return typeof value === "string" && value.length <= 4096 && /^[A-Za-z0-9._-]+$/.test(value);
}

function imageType(bytes) {
  if (bytes.length < 12) return "";
  if (bytes.subarray(0, 8).equals(pngSignature)) return "image/png";
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return "image/jpeg";
  if (bytes.toString("ascii", 0, 4) === "RIFF" && bytes.toString("ascii", 8, 12) === "WEBP") return "image/webp";
  return "";
}

function documentMimeType(bytes) {
  const img = imageType(bytes);
  if (img) return img;
  if (bytes.length >= 5 && bytes.subarray(0, 5).equals(pdfSignature)) return "application/pdf";
  return "";
}

function cleanFileName(value, fallback) {
  if (typeof value !== "string") return fallback;
  const base = value.split(/[\\/]/).pop()?.replace(/[^\w.\- ()]/g, "_").trim() ?? "";
  return base ? base.slice(0, 120) : fallback;
}

function pruneUploadTokens() {
  const now = Date.now();
  for (const [id, entry] of uploadTokens.entries()) {
    if (entry.expiresAt <= now) uploadTokens.delete(id);
  }
}

function verifyUploadToken(id, header) {
  pruneUploadTokens();
  const entry = uploadTokens.get(id);
  return Boolean(entry && typeof header === "string" && header === entry.token && entry.expiresAt > Date.now());
}

async function documentBody(request, docType) {
  const contentType = request.headers["content-type"] ?? "";
  if (!/^multipart\/form-data\s*;/i.test(contentType)) {
    throw new ApiError(415, "Upload a document file.");
  }
  const body = await readBody(request, documentLimit + 32 * 1024);
  let form;
  try {
    form = await new Response(body, { headers: { "Content-Type": contentType } }).formData();
  } catch {
    throw new ApiError(400, "The document upload was incomplete. Please try again.");
  }
  const file = form.get("file");
  if (!file || typeof file === "string" || !file.size) {
    throw new ApiError(400, "Choose a file to upload.");
  }
  if (file.size > documentLimit) throw new ApiError(413, "Choose a file under 3 MB.");
  const bytes = Buffer.from(await file.arrayBuffer());
  const mimeType = documentMimeType(bytes);
  if (!mimeType) throw new ApiError(400, "Choose a JPEG, PNG, WebP image or PDF file.");
  return {
    file_name: cleanFileName(file.name, `${docType}.${mimeType === "application/pdf" ? "pdf" : "jpg"}`),
    mime_type: mimeType,
    file_data: "\\x" + bytes.toString("hex"),
  };
}

async function photoOnlyBody(request) {
  const contentType = request.headers["content-type"] ?? "";
  if (!/^multipart\/form-data\s*;/i.test(contentType)) {
    throw new ApiError(415, "Upload a photograph.");
  }
  const body = await readBody(request, photoLimit + 32 * 1024);
  let form;
  try {
    form = await new Response(body, { headers: { "Content-Type": contentType } }).formData();
  } catch {
    throw new ApiError(400, "The photograph upload was incomplete. Please try again.");
  }
  const photo = form.get("photo");
  if (!photo || typeof photo === "string" || !photo.size) {
    throw new ApiError(400, "Choose a photograph to upload.");
  }
  if (photo.size > photoLimit) throw new ApiError(413, "Choose a photograph under 2 MB.");
  const bytes = Buffer.from(await photo.arrayBuffer());
  const photoType = imageType(bytes);
  if (!photoType) throw new ApiError(400, "Choose a JPEG, PNG, or WebP photograph.");
  return { photo_type: photoType, photo_data: "\\x" + bytes.toString("hex") };
}

function validateDetails(values) {
  const details = {};
  for (const name of [...Object.keys(requiredFields), ...optionalFields]) {
    const value = values[name];
    const min = requiredFields[name] ?? 0;
    const max = name === "email" ? 254 : name.endsWith("phone") ? 32 : 120;
    if ((value == null || value === "") && !min) continue;
    const text = field(value, min, max);
    if (!text && (min || typeof value !== "string" || value.trim())) {
      throw new ApiError(400, "Check the required fields and field lengths.");
    }
    if (text) details[name] = text;
  }
  for (const name of nameFields) {
    if (details[name] && !namePattern.test(details[name])) {
      throw new ApiError(400, "Names can only contain letters, spaces, apostrophes, periods, or hyphens.");
    }
  }
  for (const phone of [details.phone, details.emergency_phone].filter(Boolean)) {
    const digits = phone.replace(/\D/g, "");
    if (!/^\+?[\d ().-]+$/.test(phone) || digits.length < 7 || digits.length > 15) {
      throw new ApiError(400, "Enter valid phone numbers.");
    }
    if (phone.startsWith("+91") && !/^[6-9]\d{9}$/.test(digits.slice(2))) {
      throw new ApiError(400, "Enter a valid 10-digit Indian mobile number after +91.");
    }
    if (!phone.startsWith("+") && digits.length === 10 && !/^[6-9]\d{9}$/.test(digits)) {
      throw new ApiError(400, "Enter a valid Indian mobile number starting with 6–9.");
    }
  }
  for (const date of [details.birth_date, details.joining_date].filter(Boolean)) {
    const parsed = new Date(date);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !Number.isFinite(parsed.valueOf()) || parsed.toISOString().slice(0, 10) !== date) {
      throw new ApiError(400, "Enter valid dates.");
    }
  }
  if (details.email && !/^[^\s@]+@[^\s@]+$/.test(details.email)) {
    throw new ApiError(400, "Enter a valid email address.");
  }
  return details;
}

async function applicationBody(request) {
  const contentType = request.headers["content-type"] ?? "";
  if (!/^multipart\/form-data\s*;/i.test(contentType)) {
    throw new ApiError(415, "Submit the form with a photograph.");
  }
  const body = await readBody(request, photoLimit + 32 * 1024);
  let form;
  try {
    form = await new Response(body, { headers: { "Content-Type": contentType } }).formData();
  } catch {
    throw new ApiError(400, "The application upload was incomplete. Please try again.");
  }
  const details = form.get("details");
  const photo = form.get("photo");
  if (typeof details !== "string" || !photo || typeof photo === "string" || !photo.size) {
    throw new ApiError(400, "Complete the form and attach a photograph.");
  }
  if (photo.size > photoLimit) throw new ApiError(413, "Choose a photograph under 2 MB.");
  const values = validateDetails(jsonObject(details));
  const bytes = Buffer.from(await photo.arrayBuffer());
  const photoType = imageType(bytes);
  if (!photoType) throw new ApiError(400, "Choose a JPEG, PNG, or WebP photograph.");
  const { full_name, phone, position } = values;
  return { full_name, phone, position, details: values, photo_type: photoType, photo_data: "\\x" + bytes.toString("hex") };
}

function portalUser(user) {
  const role = user?.app_metadata?.solar_one_role;
  if (!user?.id || role !== "hr") {
    throw new ApiError(403, "This account does not have access to the HR workspace.");
  }
  return { id: user.id, email: user.email, role };
}

export function createApi({ supabaseUrl, publishableKey, documentSecretKey, appOrigin, fetcher = fetch }) {
  const origin = new URL(appOrigin).origin;
  const secureCookie = origin.startsWith("https:");
  const configured =
    /^sb_publishable_[A-Za-z0-9_-]+$/.test(publishableKey ?? "") &&
    /^https:\/\/[a-z0-9-]+\.supabase\.co\/?$/i.test(supabaseUrl ?? "");

  function cookie(token, maxAge) {
    return `${sessionName}=${encodeURIComponent(token)}; Path=${apiPrefix}; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secureCookie ? "; Secure" : ""}`;
  }

  async function supabase(path, { token, method = "GET", body, prefer, privateDocumentWrite = false } = {}) {
    if (!configured) throw new ApiError(503, "The backend needs its Supabase URL and publishable key.");
    if (privateDocumentWrite && (path !== documentsTable || method !== "POST" || token || !/^sb_secret_[A-Za-z0-9_-]+$/.test(documentSecretKey ?? ""))) {
      throw new ApiError(503, "Secure document upload is not configured. Contact HR to attach documents to your saved record.");
    }
    let response;
    try {
      response = await fetcher(new URL(path, supabaseUrl), {
        method,
        redirect: "error",
        signal: AbortSignal.timeout(body?.photo_data || body?.file_data ? 30000 : 8000),
        headers: {
          apikey: privateDocumentWrite ? documentSecretKey : publishableKey,
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
          ...(body ? { "Content-Type": "application/json" } : {}),
          ...(prefer ? { Prefer: prefer } : {}),
        },
        body: body ? JSON.stringify(body) : undefined,
      });
    } catch {
      throw new ApiError(502, "The backend could not reach Supabase. Try again shortly.");
    }
    if (response.status === 204) return { response };
    return { response, data: await response.json().catch(() => null) };
  }

  async function authenticatedUser(token) {
    const { response, data } = await supabase("/auth/v1/user", { token });
    if (response.status === 401 || response.status === 403) {
      throw new ApiError(401, "Your session expired. Sign in again.");
    }
    if (!response.ok || !data) throw new ApiError(502, "Supabase could not verify your session.");
    return portalUser(data);
  }

  async function requireSession(request) {
    const value = request.headers.cookie?.split(";").map((part) => part.trim())
      .find((part) => part.startsWith(`${sessionName}=`));
    const token = value?.slice(sessionName.length + 1);
    if (!validToken(token)) throw new ApiError(401, "Sign in to continue.");
    return { token, user: await authenticatedUser(token) };
  }

  async function passwordSession(response, email, password) {
    const { response: upstream, data } = await supabase("/auth/v1/token?grant_type=password", {
      method: "POST",
      body: { email, password },
    });
    if (upstream.status === 429) throw new ApiError(429, "Too many attempts. Try again later.");
    if (upstream.status === 400 || (upstream.status === 401 && data?.error_code === "invalid_credentials")) {
      throw new ApiError(401, "Check your email and password and try again.");
    }
    if (!upstream.ok || !validToken(data?.access_token) || !Number.isInteger(data.expires_in) || data.expires_in <= 0) {
      throw new ApiError(502, "Supabase sign-in is unavailable.");
    }
    const user = portalUser(data.user);
    return reply(response, 200, { user }, cookie(data.access_token, data.expires_in));
  }

  async function readApplication(request, response, id, photoOnly) {
    const { token } = await requireSession(request);
    const query = new URLSearchParams({
      id: `eq.${id}`,
      limit: "1",
      select: photoOnly ? "photo_data,photo_type" : `${projection},details,photo_type`,
    });
    const { response: upstream, data } = await supabase(`${applications}?${query}`, { token });
    if (!upstream.ok || !Array.isArray(data)) throw new ApiError(502, "The application could not be loaded.");
    const application = data[0];
    if (!application) throw new ApiError(404, "Application not found.");
    if (!photoOnly) {
      const { photo_type, ...details } = application;
      let documents = [];
      try {
        const docsQuery = new URLSearchParams({
          application_id: `eq.${id}`,
          select: "doc_type,file_name,mime_type,uploaded_at",
          order: "doc_type.asc",
        });
        const { response: docsRes, data: docsData } = await supabase(`${documentsTable}?${docsQuery}`, { token });
        if (docsRes.ok && Array.isArray(docsData)) documents = docsData;
      } catch {
        // Documents table may not be provisioned yet
      }
      return reply(response, 200, { application: { ...details, hasPhoto: Boolean(photo_type), documents } });
    }
    const hex = application.photo_data;
    if (typeof hex !== "string" || !/^\\x(?:[a-f0-9]{2})+$/i.test(hex) || hex.length > photoLimit * 2 + 2) {
      throw new ApiError(404, "Photograph not found.");
    }
    const bytes = Buffer.from(hex.slice(2), "hex");
    const contentType = imageType(bytes);
    if (!contentType || contentType !== application.photo_type) throw new ApiError(404, "Photograph not found.");
    response.writeHead(200, {
      "Content-Type": contentType,
      "Content-Length": bytes.length,
      "Cache-Control": "private, no-store",
      "X-Content-Type-Options": "nosniff",
      "Cross-Origin-Resource-Policy": "same-origin",
      "Content-Security-Policy": "default-src 'none'",
    });
    response.end(bytes);
  }

  async function updateApplication(request, response, id) {
    const { token } = await requireSession(request);
    const input = await jsonBody(request);
    const rawDetails = input.details && typeof input.details === "object" && !Array.isArray(input.details)
      ? input.details
      : input;
    const values = validateDetails(rawDetails);
    const { full_name, phone, position } = values;
    const query = new URLSearchParams({
      id: `eq.${id}`,
      select: `${projection},details,photo_type`,
    });
    const { response: upstream, data } = await supabase(`${applications}?${query}`, {
      token,
      method: "PATCH",
      body: { full_name, phone, position, details: values },
      prefer: "return=representation",
    });
    if (upstream.status === 403 || data?.code === "42501") {
      throw new ApiError(403, "Update permission is not enabled in Supabase yet. Add the HR UPDATE policy to enable editing.");
    }
    if (!upstream.ok || !Array.isArray(data)) {
      throw new ApiError(502, "The application could not be updated. Try again shortly.");
    }
    const updated = data[0];
    if (!updated) {
      throw new ApiError(404, "Application not found or update permission is not enabled in Supabase.");
    }
    const { photo_type, ...details } = updated;
    return reply(response, 200, { application: { ...details, hasPhoto: Boolean(photo_type) } });
  }

  async function updatePhoto(request, response, id) {
    const { token } = await requireSession(request);
    const body = await photoOnlyBody(request);
    const query = new URLSearchParams({ id: `eq.${id}`, select: "id,photo_type" });
    const { response: upstream, data } = await supabase(`${applications}?${query}`, {
      token,
      method: "PATCH",
      body,
      prefer: "return=representation",
    });
    if (upstream.status === 403 || data?.code === "42501") {
      throw new ApiError(403, "Photo update permission is not enabled in Supabase yet. Run the updated SQL grant.");
    }
    if (!upstream.ok || !Array.isArray(data)) {
      throw new ApiError(502, "Could not update the photograph. Try again shortly.");
    }
    if (!data.length) throw new ApiError(404, "Application not found.");
    return reply(response, 200, { hasPhoto: true });
  }

  async function readDocument(request, response, id, docType) {
    const { token } = await requireSession(request);
    const query = new URLSearchParams({
      application_id: `eq.${id}`,
      doc_type: `eq.${docType}`,
      limit: "1",
      select: "file_name,mime_type,file_data",
    });
    const { response: upstream, data } = await supabase(`${documentsTable}?${query}`, { token });
    if (upstream.status === 404 || data?.code === "PGRST205") {
      throw new ApiError(404, "Document storage is not set up in Supabase yet.");
    }
    if (!upstream.ok || !Array.isArray(data)) {
      throw new ApiError(502, "Could not load the document.");
    }
    const doc = data[0];
    if (!doc) throw new ApiError(404, "Document not found.");
    const hex = doc.file_data;
    if (typeof hex !== "string" || !/^\\x(?:[a-f0-9]{2})+$/i.test(hex) || hex.length > documentLimit * 2 + 2) {
      throw new ApiError(404, "Document not found.");
    }
    const bytes = Buffer.from(hex.slice(2), "hex");
    const contentType = documentMimeType(bytes);
    if (!contentType || contentType !== doc.mime_type) throw new ApiError(404, "Document not found.");
    const safeName = cleanFileName(doc.file_name, docType).replace(/"/g, "");
    response.writeHead(200, {
      "Content-Type": contentType,
      "Content-Length": bytes.length,
      "Content-Disposition": `inline; filename="${safeName}"`,
      "Cache-Control": "private, no-store",
      "X-Content-Type-Options": "nosniff",
      "Cross-Origin-Resource-Policy": "same-origin",
      "Content-Security-Policy": "default-src 'none'",
    });
    response.end(bytes);
  }

  async function saveDocument(request, response, id, docType, isPublicUpload) {
    let token;
    if (isPublicUpload) {
      if (docType.toLowerCase().startsWith("other_")) throw new ApiError(403, "Additional documents can only be uploaded by HR.");
      if (!verifyUploadToken(id, request.headers["x-upload-token"])) {
        throw new ApiError(403, "Upload session expired. Contact HR to attach documents.");
      }
    } else {
      ({ token } = await requireSession(request));
    }
    const payload = await documentBody(request, docType);
    if (docType.toLowerCase().startsWith("other_")) {
      const expected = "other_" + createHash("sha256").update(Buffer.from(payload.file_data.slice(2), "hex")).digest("hex");
      if (docType !== expected) throw new ApiError(400, "Additional document checksum did not match.");
    }
    const body = { application_id: id, doc_type: docType, ...payload, uploaded_at: new Date().toISOString() };
    const query = new URLSearchParams({ on_conflict: "application_id,doc_type" });
    const { response: upstream, data } = await supabase(
      isPublicUpload ? documentsTable : `${documentsTable}?${query}`,
      {
        token,
        privateDocumentWrite: isPublicUpload,
        method: "POST",
        body,
        prefer: isPublicUpload ? "return=minimal" : docType.toLowerCase().startsWith("other_") ? "resolution=ignore-duplicates,return=representation" : "resolution=merge-duplicates,return=representation",
      },
    );
    if (upstream.status === 404 || data?.code === "PGRST205") {
      throw new ApiError(503, "Document storage table is not set up in Supabase yet. Run the SQL to enable uploads.");
    }
    if (upstream.status === 403 || data?.code === "42501") {
      throw new ApiError(403, "Document upload permission is not enabled in Supabase yet.");
    }
    if (!upstream.ok) {
      if (docType.toLowerCase().startsWith("other_") && data?.code === "23514") throw new ApiError(503, "Additional document storage is not enabled in Supabase yet. Apply the updated document type constraint.");
      throw new ApiError(502, "Could not save the document. Try again shortly.");
    }
    const saved = Array.isArray(data) ? data[0] : null;
    return reply(response, 200, {
      document: saved
        ? {
            doc_type: saved.doc_type,
            file_name: saved.file_name,
            mime_type: saved.mime_type,
            uploaded_at: saved.uploaded_at,
          }
        : {
            doc_type: docType,
            file_name: payload.file_name,
            mime_type: payload.mime_type,
            uploaded_at: body.uploaded_at,
          },
    });
  }

  async function deleteDocument(request, response, id, docType) {
    const { token } = await requireSession(request);
    const query = new URLSearchParams({
      application_id: `eq.${id}`,
      doc_type: `eq.${docType}`,
      select: "id",
    });
    const { response: upstream, data } = await supabase(`${documentsTable}?${query}`, {
      token,
      method: "DELETE",
      prefer: "return=representation",
    });
    if (upstream.status === 403 || data?.code === "42501") {
      throw new ApiError(403, "Document delete permission is not enabled in Supabase yet.");
    }
    if (!upstream.ok) throw new ApiError(502, "Could not remove the document.");
    return reply(response, 200, { deleted: true, doc_type: docType });
  }

  async function deleteApplication(request, response, id) {
    const { token } = await requireSession(request);
    const query = new URLSearchParams({ id: `eq.${id}`, select: "id" });
    const { response: upstream, data } = await supabase(`${applications}?${query}`, {
      token,
      method: "DELETE",
      prefer: "return=representation",
    });
    if (upstream.status === 403 || data?.code === "42501") {
      throw new ApiError(403, "Delete permission is not enabled in Supabase yet. Add the HR DELETE policy to enable deleting.");
    }
    if (!upstream.ok || !Array.isArray(data)) {
      throw new ApiError(502, "The application could not be deleted. Try again shortly.");
    }
    if (!data.length) {
      throw new ApiError(404, "Application not found or delete permission is not enabled in Supabase.");
    }
    return reply(response, 200, { deleted: true, id });
  }

  return createServer(async (request, response) => {
    try {
      const path = new URL(request.url, "http://localhost").pathname;
      const route = `${request.method} ${path}`;
      if (["POST", "PUT", "PATCH", "DELETE"].includes(request.method) && request.headers.origin !== origin) {
        throw new ApiError(403, "Open the portal from its configured address.");
      }
      const docRoute = documentPath.exec(path);
      if (docRoute && request.method === "GET") {
        return await readDocument(request, response, docRoute[1], docRoute[2]);
      }
      if (docRoute && request.method === "PUT") {
        return await saveDocument(request, response, docRoute[1], docRoute[2], false);
      }
      if (docRoute && request.method === "POST") {
        return await saveDocument(request, response, docRoute[1], docRoute[2], true);
      }
      if (docRoute && request.method === "DELETE") {
        return await deleteDocument(request, response, docRoute[1], docRoute[2]);
      }
      const application = applicationPath.exec(path);
      if (application && request.method === "GET") {
        return await readApplication(request, response, application[1], Boolean(application[2]));
      }
      if (application && application[2] && request.method === "PUT") {
        return await updatePhoto(request, response, application[1]);
      }
      if (application && !application[2] && request.method === "PATCH") {
        return await updateApplication(request, response, application[1]);
      }
      if (application && !application[2] && request.method === "DELETE") {
        return await deleteApplication(request, response, application[1]);
      }
      switch (route) {
        case `GET ${apiPrefix}/health`: {
          const { response: upstream } = await supabase("/auth/v1/settings");
          if (!upstream.ok) throw new ApiError(502, "Supabase rejected the connection.");
          return reply(response, 200, { supabase: "connected" });
        }
        case `POST ${apiPrefix}/session`: {
          const input = await jsonBody(request);
          const email = field(input.email, 3, 254);
          const password = input.password;
          if (!email.includes("@") || typeof password !== "string" || !password.length || password.length > 1024) {
            throw new ApiError(400, "Enter your work email and password.");
          }
          return await passwordSession(response, email, password);
        }
        case `POST ${apiPrefix}/complete-invitation`: {
          const { token, password } = await jsonBody(request);
          if (!validToken(token)) throw new ApiError(401, "Open the Supabase invitation to continue.");
          if (typeof password !== "string" || password.length < 12 || password.length > 72) {
            throw new ApiError(400, "Choose a password between 12 and 72 characters.");
          }
          const user = await authenticatedUser(token);
          if (!user.email) throw new ApiError(400, "This HR account has no email address.");
          const { response: updated, data } = await supabase("/auth/v1/user", {
            token,
            method: "PUT",
            body: { password },
          });
          if (updated.status === 401 || updated.status === 403) {
            throw new ApiError(401, "This invitation session expired. Ask for a fresh invite.");
          }
          if (data?.error_code === "weak_password") {
            throw new ApiError(400, "Choose a stronger password and try again.");
          }
          if (!updated.ok) throw new ApiError(502, "Supabase could not save the password. Try again shortly.");
          try {
            return await passwordSession(response, user.email, password);
          } catch {
            return reply(response, 200, { user: null });
          }
        }
        case `GET ${apiPrefix}/session`: {
          const { user } = await requireSession(request);
          return reply(response, 200, { user });
        }
        case `POST ${apiPrefix}/sign-out`: {
          try {
            const { token } = await requireSession(request);
            const { response: upstream } = await supabase("/auth/v1/logout?scope=local", { token, method: "POST" });
            if (!upstream.ok && upstream.status !== 401) throw new ApiError(502, "Supabase sign-out is unavailable.");
          } catch (error) {
            if (!(error instanceof ApiError) || ![401, 403].includes(error.status)) throw error;
          }
          return reply(response, 200, { signedOut: true }, cookie("", 0));
        }
        case `GET ${apiPrefix}/applications/export`: {
          const { token } = await requireSession(request);
          const pageSize = 500;
          const maxRows = 10000;
          const rows = [];
          for (let offset = 0; offset < maxRows; offset += pageSize) {
            const query = new URLSearchParams({
              select: `${projection},details`,
              order: "submitted_at.desc,id.desc",
              limit: String(pageSize),
              offset: String(offset),
            });
            const { response: upstream, data } = await supabase(`${applications}?${query}`, { token });
            if (!upstream.ok || !Array.isArray(data)) {
              throw new ApiError(502, "The applications could not be exported right now.");
            }
            rows.push(...data);
            if (data.length < pageSize) break;
          }
          return reply(response, 200, { applications: rows });
        }
        case `POST ${apiPrefix}/applications/import`: {
          const { token } = await requireSession(request);
          if (request.headers["content-type"]?.split(";")[0].trim() !== "application/json") {
            throw new ApiError(415, "Send a JSON request.");
          }
          const input = jsonObject((await readBody(request, 1024 * 1024)).toString("utf8"));
          if (!Array.isArray(input.rows) || !input.rows.length) {
            throw new ApiError(400, "Include at least one employee row to import.");
          }
          if (input.rows.length > 500) {
            throw new ApiError(400, "Import up to 500 employees at a time.");
          }
          const records = input.rows.map((raw, index) => {
            try {
              const values = validateDetails(raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {});
              const { full_name, phone, position } = values;
              return { full_name, phone, position, details: values };
            } catch (error) {
              const message = error instanceof ApiError ? error.message : "Invalid row values.";
              throw new ApiError(400, `Row ${index + 1}: ${message}`);
            }
          });
          const { response: upstream, data } = await supabase(applications, {
            token,
            method: "POST",
            body: records,
            prefer: "return=representation",
          });
          if (upstream.status === 403 || data?.code === "42501") {
            throw new ApiError(403, "Bulk import permission is not enabled in Supabase yet. Add the HR INSERT policy.");
          }
          if (data?.code === "23502") {
            throw new ApiError(400, "Supabase requires photo_data/photo_type to be nullable for Excel import without photos.");
          }
          if (!upstream.ok || !Array.isArray(data)) {
            throw new ApiError(502, "Could not import employees right now. Try again shortly.");
          }
          return reply(response, 201, {
            imported: data.length,
            applications: data.map(({ id, full_name, phone, position, submitted_at }) => ({
              id,
              full_name,
              phone,
              position,
              submitted_at,
            })),
          });
        }
        case `GET ${apiPrefix}/applications`: {
          const { token } = await requireSession(request);
          const query = new URLSearchParams({
            select: projection,
            order: "submitted_at.desc,id.desc",
            limit: "501",
          });
          const { response: upstream, data } = await supabase(`${applications}?${query}`, { token });
          if (!upstream.ok || !Array.isArray(data)) {
            throw new ApiError(502, "The application table is unavailable. Contact the portal administrator.");
          }
          return reply(response, 200, { applications: data.slice(0, 500), hasMore: data.length > 500 });
        }
        case `POST ${apiPrefix}/applications`: {
          const body = await applicationBody(request);
          const newId = randomUUID();
          let { response: upstream, data } = await supabase(applications, {
            method: "POST",
            body: { id: newId, ...body },
            prefer: "return=minimal",
          });
          let assignedId = newId;
          // Fallback if anon doesn't have INSERT grant on id column yet
          if (!upstream.ok && data?.code === "42501") {
            assignedId = "";
            ({ response: upstream, data } = await supabase(applications, {
              method: "POST",
              body,
              prefer: "return=minimal",
            }));
          }
          if (!upstream.ok) {
            if (["PGRST205", "PGRST204", "42501"].includes(data?.code)) {
              throw new ApiError(503, "Application storage is being set up. Contact HR before submitting.");
            }
            throw new ApiError(502, "The application could not be saved. Try again shortly.");
          }
          let uploadToken = "";
          if (assignedId) {
            pruneUploadTokens();
            uploadToken = randomBytes(24).toString("base64url");
            uploadTokens.set(assignedId, { token: uploadToken, expiresAt: Date.now() + 15 * 60 * 1000 });
          }
          return reply(response, 201, { submitted: true, id: assignedId || null, uploadToken: uploadToken || null });
        }
        default:
          return reply(response, 404, { error: "API endpoint not found." });
      }
    } catch (error) {
      const status = error instanceof ApiError ? error.status : 500;
      return reply(response, status, { error: status === 500 ? "Something went wrong." : error.message });
    }
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const host = process.env.HOST ?? "127.0.0.1";
  const port = Number(process.env.PORT ?? "8787");
  createApi({
    supabaseUrl: process.env.SUPABASE_URL,
    publishableKey: process.env.SUPABASE_PUBLISHABLE_KEY,
    documentSecretKey: process.env.SUPABASE_DOCUMENT_SECRET_KEY,
    appOrigin: process.env.APP_ORIGIN ?? "http://localhost:8080",
  }).listen(port, host, () => console.log(`Solar One API listening on http://${host}:${port}`));
}
