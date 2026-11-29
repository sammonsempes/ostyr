use cloud_cost::fetch_error::{HttpClass, HttpFailure};
use cloud_cost::fetch_model::{HttpRequest, HttpResponse};


pub const HEADER: &str = "BilledCost,BillingCurrency,BillingAccountId,ChargePeriodStart,ServiceName,Tags";


pub const LISTING: &str =
    "<?xml version=\"1.0\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><EncodingType>url</EncodingType>\
<Contents><Key>exports/jan.csv</Key><ETag>&quot;e1&quot;</ETag><Size>1</Size></Contents></ListBucketResult>";


pub const STATUS_OK: u16 = 200;


/// One bucket holding `exports/jan.csv`: 60 USD on 2026-01-05.
pub fn http(request: &HttpRequest) -> Result<HttpResponse, HttpFailure> {
    if request.url.contains("list-type") {
        Ok(HttpResponse {
            status: STATUS_OK,
            body: LISTING.as_bytes().to_vec(),
        })
    } else if request.url.contains("jan.csv") {
        Ok(HttpResponse {
            status: STATUS_OK,
            body: format!("{HEADER}\n60,USD,acct,2026-01-05T10:00:00Z,compute,\n").into_bytes(),
        })
    } else {
        Err(HttpFailure(HttpClass::Other))
    }
}
