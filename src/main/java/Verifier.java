import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collection;
import java.security.NoSuchProviderException;
import java.security.Security;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DefaultAlgorithmNameFinder;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.tsp.TSPException;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.tsp.TimeStampTokenInfo;

import org.bouncycastle.cms.SignerId;
import org.bouncycastle.cms.SignerInformation;

import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.util.encoders.Hex;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.cms.SignerInformationVerifier;
import org.bouncycastle.asn1.x500.X500Name;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;
import java.util.HashMap;

public final class Verifier {

	public static void main(String[] args) throws Exception {
		if (args.length == 1 && "--help".equals(args[0])) {
			printHelp();
			return;
		}

		String responseFn = ((args.length > 0) ? args[0] : "");
		String CertificatesFn = ((args.length > 1) ? args[1] : "");

		byte[] tsRespBytes = Files.readAllBytes(Paths.get(responseFn));
		parseResponse(tsRespBytes, CertificatesFn);

	}

	public static void parseResponse(byte[] tsRespBytes, String CertificatesFn)
			throws TSPException, IOException, CertificateException, NoSuchProviderException, OperatorCreationException {
		Security.addProvider(new BouncyCastleProvider());

		TimeStampResponse tsResp = new TimeStampResponse(tsRespBytes);

		System.out.println("Status info:");
		System.out.println(tsResp.getStatus() + " " + tsResp.getStatusString());
		System.out.println(
				"Failure info: " + (tsResp.getFailInfo() == null ? "unspecified" : tsResp.getFailInfo().getString()));

		TimeStampToken token = tsResp.getTimeStampToken();
		if (token == null) {
			throw new IllegalStateException("No TimeStampToken found in response");
		}

		System.out.println();
		System.out.println("TST info:");

		TimeStampTokenInfo info = token.getTimeStampInfo();

		byte[] imprint = info.getMessageImprintDigest();
		System.out.println("Policy OID:" + info.getPolicy());
		System.out.println("Nonce: " + (info.getNonce() != null ? info.getNonce() : "unspecified"));

		SignerId sid = token.getSID();

		X509CertificateHolder tsaCert = null;
		if (!token.getCertificates().getMatches(sid).isEmpty())
			tsaCert = (X509CertificateHolder) token.getCertificates().getMatches(sid).iterator().next();

		SignerInformation signerInfo = token.toCMSSignedData().getSignerInfos().get(sid);

		System.out.println("tokenSerial: " + info.getSerialNumber());

		if (info.getExtensions() != null)
			System.out.println("has critical extensions");

		DefaultAlgorithmNameFinder hashAlgoFinder = new DefaultAlgorithmNameFinder();

		System.out.println("Imprint: " + hashAlgoFinder.getAlgorithmName(info.getMessageImprintAlgOID()).toString()
				+ ": " + Hex.toHexString(imprint));

		System.out.println("Timestamp: " + info.getGenTime().toGMTString());
		System.out.println("Accuracy: " + (info.getGenTimeAccuracy()!=null?" +-" + info.getGenTimeAccuracy():"unspecified"));
		System.out.println("Ordering: " + info.isOrdered());
		System.out.println("TSA name: " + (info.getTsa() != null ? info.getTsa() : "unspecified"));

		X500Name signerCertIssuer = signerInfo.getSID().getIssuer();
		System.out.println("Signer Issuer: " + signerCertIssuer);

		BigInteger signerCertSerialNumber = signerInfo.getSID().getSerialNumber();
		System.out.println(
				"Signer Serial:" + signerCertSerialNumber + " (0x" + signerCertSerialNumber.toString(16) + ")");

		System.out.println("Signer Version: " + signerInfo.getVersion());
		System.out.println("Signature Algorithm: "
				+ hashAlgoFinder.getAlgorithmName(new ASN1ObjectIdentifier(signerInfo.getEncryptionAlgOID())));

		X509CertificateHolder signerCert = null;
		Map<X500Name, X509CertificateHolder> certificateMap = new HashMap<X500Name, X509CertificateHolder>();
		for (X509CertificateHolder certificate : token.getCertificates().getMatches(null)) {
			if (signerCertIssuer.equals(certificate.getIssuer())
					&& signerCertSerialNumber.equals(certificate.getSerialNumber())) {
				signerCert = certificate;
			}
			certificateMap.put(certificate.getSubject(), certificate);
		}

		List<X509Certificate> tspCertificateChain = new ArrayList<X509Certificate>();
		JcaX509CertificateConverter x509converter = new JcaX509CertificateConverter();
		x509converter.setProvider("BC");

		if (CertificatesFn.length() > 0) {
			readDerChain(CertificatesFn).forEach(e -> tspCertificateChain.add(e));
		}

		if (signerCert == null) {
			System.out.println("Cert not embedded in TSR");
			Optional<X509Certificate> res = tspCertificateChain.parallelStream()
					.filter(e -> ((e.getSerialNumber().equals(signerCertSerialNumber)))).findFirst();
			if (res.isPresent()) {

				tsaCert = new X509CertificateHolder(res.get().getEncoded());
				System.out.println("signer cert from file " + res.get().getSubjectDN());
				System.out.println("  issued by " + res.get().getIssuerX500Principal());
			}

		}

		if (tsaCert != null) {

			if (signerCert != null) {
				X509CertificateHolder certificate = signerCert;
				do {
					System.out.println(
							"cert chain: " + certificate.getSubject() + ", serial: " + certificate.getSerialNumber());
					tspCertificateChain.add(x509converter.getCertificate(certificate));
					if (certificate.getSubject().equals(certificate.getIssuer())) {
						break;
					}
					certificate = certificateMap.get(certificate.getIssuer());
				} while (null != certificate);
			}

			SignerInformationVerifier verifier = new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC")
					.build(tsaCert);

			token.validate(verifier);
			System.out.println("Token Signature validated successfully.");
		} else {
			System.out.println("Token Signature not verified. No certificate");
		}
	}

	public static List<X509Certificate> readDerChain(String path)
			throws FileNotFoundException, IOException, CertificateException, NoSuchProviderException {
		Security.addProvider(new BouncyCastleProvider());

		try (FileInputStream in = new FileInputStream(path)) {
			CertificateFactory cf = CertificateFactory.getInstance("X.509", "BC");
			Collection<? extends java.security.cert.Certificate> certs = cf.generateCertificates(in);

			return certs.stream().map(c -> (X509Certificate) c).collect(Collectors.toList());
		}
	}

	private static void printHelp() {
		System.out.println(" v0.0.1");
		System.out.println("Usage: [options] <ResponseFile.tsr> <certchain.der>");
		System.out.println();
		System.out.println("Options:");
		System.out.println("  --help    Show this help information");
	}
}