#import <UIKit/UIKit.h>
@interface Reader : UIResponder <UIApplicationDelegate>
@property(strong,nonatomic) UIWindow *window;
@end
@implementation Reader
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)opts {
    self.window=[[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.rootViewController=[UIViewController new];
    [self.window makeKeyAndVisible];
    application.idleTimerDisabled=YES;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0), ^{
        [self run];
    });
    return YES;
}
- (void)run {
    NSString *path=[NSHomeDirectory() stringByAppendingPathComponent:@"Documents/log"];
    NSMutableString *log=[NSMutableString stringWithFormat:@"iOS %@\n",UIDevice.currentDevice.systemVersion];
    [log writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
    NSProcessInfo *info=NSProcessInfo.processInfo;
    double start=info.systemUptime, due=start+60;
    int n=0,errors=0;
    NSMutableArray *times=[NSMutableArray new];
    while(info.systemUptime-start<14400 && errors<40) {
        @autoreleasepool {
            double t=info.systemUptime;
            NSMutableURLRequest *r=[NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"http://127.0.0.1:8765/mcp"]];
            r.HTTPMethod=@"POST";
            r.timeoutInterval=5;
            [r setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
            [r setValue:@"application/json, text/event-stream" forHTTPHeaderField:@"Accept"];
            r.HTTPBody=[NSJSONSerialization dataWithJSONObject:@{@"jsonrpc":@"2.0",@"id":@(n),@"method":@"tools/call",@"params":@{@"name":@"agentix_shadow_summary",@"arguments":@{}}} options:0 error:nil];
            NSURLResponse *resp=nil;
            NSError *err=nil;
            NSData *d=[NSURLConnection sendSynchronousRequest:r returningResponse:&resp error:&err];
            NSDictionary *j=d ? [NSJSONSerialization JSONObjectWithData:d options:0 error:nil] : nil;
            NSString *str=[j[@"result"][@"content"] firstObject][@"text"];
            NSDictionary *s=str ? [NSJSONSerialization JSONObjectWithData:[str dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil] : nil;
            if([(NSHTTPURLResponse *)resp statusCode]==200 && [j[@"id"] isEqual:@(n)] && [s[@"mode"] isEqual:@"shadow"] && [s[@"bans"] isEqual:@0] && [s[@"processing_errors"] isEqual:@0]) {
                [times addObject:@((info.systemUptime-t)*1000)];
            } else {
                errors++;
                if(errors<5) [log appendFormat:@"Failure %ld\n",(long)err.code];
            }
            n++;
            if(info.systemUptime>=due) {
                [times sortUsingSelector:@selector(compare:)];
                [log appendFormat:@"elapsed=%.1f requests=%d errors=%d p95_ms=%@\n",info.systemUptime-start,n,errors,times.count?times[(times.count-1)*95/100]:@(-1)];
                [log writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
                [times removeAllObjects]; due+=60;
            }
            [NSThread sleepForTimeInterval:MAX(0.,0.5-(info.systemUptime-t))];
        }
    }
    [log appendFormat:@"Finished requests=%d errors=%d\n",n,errors+(n<14400)];
    [log writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
}
@end
int main(int argc,char **argv) {
    @autoreleasepool {return UIApplicationMain(argc,argv,nil,NSStringFromClass(Reader.class));}
}
