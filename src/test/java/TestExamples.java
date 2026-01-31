import static org.junit.jupiter.api.Assertions.*;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.NoSuchProviderException;
import java.security.cert.CertificateException;

import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.tsp.TSPException;
import org.junit.jupiter.api.Test;

class TestExamples {

	static void runtest(String fn)
			throws IOException, CertificateException, NoSuchProviderException, OperatorCreationException, TSPException {
System.out.println();
System.out.println("file: " + fn);
		InputStream is = TestExamples.class.getResourceAsStream(fn);
		byte[] testd = TestHelper.readinResourceStream(is);
		Verifier.parseResponse(testd, "");
	}

	@Test
	void testNoCert()
			throws IOException, CertificateException, NoSuchProviderException, OperatorCreationException, TSPException {
		final String fn = "/rnocert.tsr";
		runtest(fn);
	}

	@Test
	void testNoCert2()
			throws IOException, CertificateException, NoSuchProviderException, OperatorCreationException, TSPException {
		final String fn = "/rwcert2.tsr";
		runtest(fn);
	}

	@Test
	void testWCert()
			throws IOException, CertificateException, NoSuchProviderException, OperatorCreationException, TSPException {
		final String fn = "/rwcert.tsr";
		runtest(fn);


	}

}
