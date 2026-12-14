package dev.coval.app.comms

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.provider.ContactsContract
import android.provider.Telephony
import android.telephony.SmsManager
import androidx.core.content.ContextCompat
import dev.coval.app.sync.OtpCodeExtractor

data class SmsInboxItem(
    val id: String,
    val address: String,
    val body: String,
    val timestampMs: Long,
    val incoming: Boolean,
    val otpCode: String?,
)

data class ContactItem(
    val id: String,
    val displayName: String,
    val phoneNumber: String,
)

/**
 * Strictly opt-in SMS & Contacts bridge.
 * Never requests permissions on launch; all methods gracefully return empty/false until
 * the user explicitly grants runtime access.
 */
object SmsContactManager {
    fun hasReadSmsPermission(context: Context): Boolean =
        ContextCompat.checkSelfPermission(context, Manifest.permission.READ_SMS) ==
            PackageManager.PERMISSION_GRANTED

    fun hasSendSmsPermission(context: Context): Boolean =
        ContextCompat.checkSelfPermission(context, Manifest.permission.SEND_SMS) ==
            PackageManager.PERMISSION_GRANTED

    fun hasContactsPermission(context: Context): Boolean =
        ContextCompat.checkSelfPermission(context, Manifest.permission.READ_CONTACTS) ==
            PackageManager.PERMISSION_GRANTED

    fun loadRecentSms(context: Context, limit: Int = 20): List<SmsInboxItem> {
        if (!hasReadSmsPermission(context)) return emptyList()
        val result = mutableListOf<SmsInboxItem>()
        val projection = arrayOf(
            Telephony.Sms._ID,
            Telephony.Sms.ADDRESS,
            Telephony.Sms.BODY,
            Telephony.Sms.DATE,
            Telephony.Sms.TYPE,
        )
        runCatching {
            context.contentResolver.query(
                Telephony.Sms.CONTENT_URI,
                projection,
                null,
                null,
                "${Telephony.Sms.DATE} DESC",
            )?.use { cursor ->
                val idIdx = cursor.getColumnIndex(Telephony.Sms._ID)
                val addrIdx = cursor.getColumnIndex(Telephony.Sms.ADDRESS)
                val bodyIdx = cursor.getColumnIndex(Telephony.Sms.BODY)
                val dateIdx = cursor.getColumnIndex(Telephony.Sms.DATE)
                val typeIdx = cursor.getColumnIndex(Telephony.Sms.TYPE)

                while (cursor.moveToNext() && result.size < limit) {
                    val id = if (idIdx >= 0) cursor.getString(idIdx).orEmpty() else continue
                    val addr = if (addrIdx >= 0) cursor.getString(addrIdx).orEmpty() else ""
                    val body = if (bodyIdx >= 0) cursor.getString(bodyIdx).orEmpty() else ""
                    val date = if (dateIdx >= 0) cursor.getLong(dateIdx) else 0L
                    val type = if (typeIdx >= 0) cursor.getInt(typeIdx) else Telephony.Sms.MESSAGE_TYPE_INBOX
                    val incoming = type == Telephony.Sms.MESSAGE_TYPE_INBOX
                    result.add(
                        SmsInboxItem(
                            id = id,
                            address = addr,
                            body = body,
                            timestampMs = date,
                            incoming = incoming,
                            otpCode = if (incoming) OtpCodeExtractor.extract(body) else null,
                        ),
                    )
                }
            }
        }
        return result
    }

    fun sendSms(context: Context, destinationAddress: String, messageBody: String): Boolean {
        val addr = destinationAddress.trim()
        val body = messageBody.trim()
        if (addr.isEmpty() || body.isEmpty() || !hasSendSmsPermission(context)) {
            return false
        }
        return runCatching {
            val manager = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                context.getSystemService(SmsManager::class.java)
            } else {
                @Suppress("DEPRECATION")
                SmsManager.getDefault()
            } ?: return false
            val parts = manager.divideMessage(body)
            if (parts.size > 1) {
                manager.sendMultipartTextMessage(addr, null, parts, null, null)
            } else {
                manager.sendTextMessage(addr, null, body, null, null)
            }
            true
        }.getOrDefault(false)
    }

    fun searchContacts(context: Context, query: String, limit: Int = 25): List<ContactItem> {
        if (!hasContactsPermission(context)) return emptyList()
        val q = query.trim().lowercase()
        val results = mutableListOf<ContactItem>()
        val projection = arrayOf(
            ContactsContract.CommonDataKinds.Phone._ID,
            ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME,
            ContactsContract.CommonDataKinds.Phone.NUMBER,
        )
        runCatching {
            context.contentResolver.query(
                ContactsContract.CommonDataKinds.Phone.CONTENT_URI,
                projection,
                null,
                null,
                "${ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME} ASC",
            )?.use { cursor ->
                val idIdx = cursor.getColumnIndex(ContactsContract.CommonDataKinds.Phone._ID)
                val nameIdx = cursor.getColumnIndex(ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME)
                val numIdx = cursor.getColumnIndex(ContactsContract.CommonDataKinds.Phone.NUMBER)
                while (cursor.moveToNext() && results.size < limit) {
                    val id = if (idIdx >= 0) cursor.getString(idIdx).orEmpty() else continue
                    val name = if (nameIdx >= 0) cursor.getString(nameIdx).orEmpty() else ""
                    val num = if (numIdx >= 0) cursor.getString(numIdx).orEmpty() else ""
                    if (q.isEmpty() || name.lowercase().contains(q) || num.lowercase().contains(q)) {
                        results.add(ContactItem(id = id, displayName = name, phoneNumber = num))
                    }
                }
            }
        }
        return results
    }
}
