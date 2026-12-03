// SPDX-License-Identifier: MPL-2.0
package local.lipt.mobile;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import java.io.*;
import java.nio.ByteBuffer;
import java.security.*;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import javax.crypto.*;
import javax.crypto.spec.*;

// Store only the envelope. Its AES key is wrapped for this installation's Keystore key.
final class Identity {
    private static final String ALIAS="lipt.mobile.enrollment.v1";
    private final AtomicFile file;
    Identity(Context ctx) {file=new AtomicFile(new File(ctx.getNoBackupFilesDir(),"profile.sealed"));}
    void remove() throws IOException {
        file.delete();
        if(present())throw new IOException("Не удалось удалить регистрацию");
    }
    boolean present(){return file.getBaseFile().isFile();}
    static byte[] read(InputStream in,int max) throws IOException {
        if(in==null) throw new IOException("Документ недоступен");
        try(in; ByteArrayOutputStream out=new ByteArrayOutputStream()){
            byte[] buf=new byte[4096]; int n;
            while((n=in.read(buf))!=-1) {
                if(out.size()+n>max) throw new IOException("Документ слишком велик");
                out.write(buf,0,n);
            }
            return out.toByteArray();
        }
    }
    static synchronized KeyStore store() throws GeneralSecurityException,IOException {
        KeyStore ks=KeyStore.getInstance("AndroidKeyStore");ks.load(null);
        if(!ks.containsAlias(ALIAS)){
            KeyPairGenerator gen=KeyPairGenerator.getInstance("RSA","AndroidKeyStore");
            gen.initialize(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(3072).setDigests(KeyProperties.DIGEST_SHA256,KeyProperties.DIGEST_SHA1)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP).build());
            gen.generateKeyPair();
        }
        return ks;
    }
    static byte[] publicKey() throws Exception {return store().getCertificate(ALIAS).getPublicKey().getEncoded();}
    byte[] open() throws Exception {return unseal(read(file.openRead(),140000));}
    static byte[] unseal(byte[] blob) throws Exception {
        ByteBuffer b=ByteBuffer.wrap(blob);
        if(blob.length<4+384+12+16 || b.getInt()!=0x4c4d4231) throw new IOException("Формат регистрации");
        byte[] wrapped=new byte[384],iv=new byte[12],ciphertext=new byte[b.remaining()-396];
        b.get(wrapped).get(iv).get(ciphertext);
        Cipher rsa=Cipher.getInstance("RSA/ECB/OAEPPadding");
        rsa.init(Cipher.DECRYPT_MODE,store().getKey(ALIAS,null),
            new OAEPParameterSpec("SHA-256","MGF1",MGF1ParameterSpec.SHA1,PSource.PSpecified.DEFAULT));
        byte[] key=rsa.doFinal(wrapped);
        try {
            Cipher aes=Cipher.getInstance("AES/GCM/NoPadding");
            aes.init(Cipher.DECRYPT_MODE,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,iv));
            aes.updateAAD(new byte[]{76,77,66,49});return aes.doFinal(ciphertext);
        } finally {Arrays.fill(key,(byte)0);}
    }
    void install(byte[] blob) throws Exception {
        byte[] next=unseal(blob),old=null;
        try {
            if(present()) old=open();
            if(!TunnelService.validate(next,old)) throw new IOException("Проверьте подпись, срок действия и поколение профиля");
            FileOutputStream out=file.startWrite();
            try {out.write(blob);file.finishWrite(out);}catch(IOException e){file.failWrite(out);throw e;}
        } finally {Arrays.fill(next,(byte)0);if(old!=null) Arrays.fill(old,(byte)0);}
    }
}
