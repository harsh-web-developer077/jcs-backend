require("dotenv").config();
const express=require("express"),mongoose=require("mongoose"),cors=require("cors"),helmet=require("helmet");
const path=require("path"),bcrypt=require("bcryptjs"),jwt=require("jsonwebtoken"),nodemailer=require("nodemailer"),crypto=require("crypto");
const rateLimit=require("express-rate-limit"),app=express(),PORT=process.env.PORT||5000;
app.use(helmet({contentSecurityPolicy:false}));
app.use(cors({origin:process.env.FRONTEND_URL||true}));
app.use(express.json({limit:"1mb"}));
app.use("/api",rateLimit({windowMs:15*60*1000,limit:250}));

const User=mongoose.model("User",new mongoose.Schema({
 name:{type:String,required:true},email:{type:String,unique:true,lowercase:true},
 role:{type:String,default:"customer"},verified:{type:Boolean,default:false},passwordHash:String
},{timestamps:true}));

const Product=mongoose.model("Product",new mongoose.Schema({
 slug:{type:String,unique:true},name:{en:String,hi:String},category:{en:String,hi:String},
 brand:String,description:{en:String,hi:String},image:String,
 price:{type:Number,default:0,min:0},
 variants:[{_id:false,id:{type:String,required:true},label:{type:String,required:true},price:{type:Number,required:true,min:0}}],
 unit:{type:String,default:"bag"},available:{type:Boolean,default:true},featured:Boolean,
 priceUpdatedAt:{type:Date,default:Date.now}
},{timestamps:true}));

const Offer=mongoose.model("Offer",new mongoose.Schema({
 title:{en:String,hi:String},description:{en:String,hi:String},image:String,
 active:{type:Boolean,default:true},startAt:Date,endAt:Date,productSlug:String
},{timestamps:true}));

const Order=mongoose.model("Order",new mongoose.Schema({
 orderNumber:{type:String,unique:true},user:{type:mongoose.Schema.Types.ObjectId,ref:"User"},
 customer:{name:String,email:String,phone:String},
 items:[{slug:String,name:{en:String,hi:String},quantity:Number,unit:String,
   variantId:String,variantLabel:String,unitPriceSnapshot:Number,lineTotal:Number}],
 subtotal:Number,deliveryFee:Number,total:Number,paymentMethod:String,
 paymentStatus:{type:String,default:"pending"},
 address:{line1:String,area:String,city:String,pincode:String,lat:Number,lng:Number},
 distanceKm:Number,status:{type:String,default:"received"},notes:String
},{timestamps:true}));

const Otp=mongoose.model("Otp",new mongoose.Schema({
 email:{type:String,index:true},hash:String,name:String,expiresAt:Date,lastSentAt:Date,
 attempts:{type:Number,default:0}
},{timestamps:true}));
const Setting=mongoose.model("Setting",new mongoose.Schema({
 key:{type:String,unique:true},value:mongoose.Schema.Types.Mixed
},{timestamps:true}));

function token(u){
 if(!process.env.JWT_SECRET||process.env.JWT_SECRET.length<32)throw Error("JWT_SECRET must be at least 32 characters");
 return jwt.sign({sub:u._id.toString(),role:u.role},process.env.JWT_SECRET,{expiresIn:process.env.JWT_EXPIRES_IN||"7d"});
}
function auth(adminOnly=false){return async(req,res,next)=>{
 try{
  let t=(req.headers.authorization||"").replace(/^Bearer /i,"");
  if(!t)return res.status(401).json({message:"Please sign in"});
  let p=jwt.verify(t,process.env.JWT_SECRET);req.user=await User.findById(p.sub);
  if(!req.user)return res.status(401).json({message:"Account not found"});
  if(adminOnly&&req.user.role!=="admin")return res.status(403).json({message:"Admin access required"});
  next();
 }catch(e){res.status(401).json({message:"Session expired or invalid"});}
}}
function mailer(){
 if(!process.env.SMTP_HOST||!process.env.SMTP_USER||!process.env.SMTP_PASS)throw Error("SMTP is not configured");
 return nodemailer.createTransport({host:process.env.SMTP_HOST,port:+(process.env.SMTP_PORT||587),
  secure:String(process.env.SMTP_SECURE)==="true",auth:{user:process.env.SMTP_USER,pass:process.env.SMTP_PASS}});
}
async function sendMail(to,subject,text){await mailer().sendMail({from:process.env.SMTP_FROM||process.env.SMTP_USER,to,subject,text});}
async function notify(subject,details){
 let email=process.env.FORMSUBMIT_EMAIL||process.env.BUSINESS_EMAIL;if(!email)return;
 try{
  let r=await fetch("https://formsubmit.co/ajax/"+encodeURIComponent(email),{
   method:"POST",headers:{"Content-Type":"application/json",Accept:"application/json"},
   body:JSON.stringify({_subject:subject,message:details.join("\n"),_template:"table"})
  });
  if(!r.ok)console.error("FormSubmit returned",r.status);
 }catch(e){console.error("FormSubmit:",e.message);}
}
function slug(s){return String(s||"").toLowerCase().trim().replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"");}
function distance(a,b,c,d){
 const rad=x=>x*Math.PI/180,R=6371,dl=rad(c-a),dn=rad(d-b);
 const x=Math.sin(dl/2)**2+Math.cos(rad(a))*Math.cos(rad(c))*Math.sin(dn/2)**2;
 return 2*R*Math.atan2(Math.sqrt(x),Math.sqrt(1-x));
}
function normalizeVariants(input){
 if(input===undefined)return undefined;
 if(!Array.isArray(input))throw Error("Size options must be a list");
 const seen=new Set();
 return input.map(v=>{
  const label=String(v.label||"").trim().slice(0,80),price=Number(v.price),id=slug(v.id||label);
  if(!label||!id||!Number.isFinite(price)||price<0)throw Error("Each size needs a label and a valid non-negative price");
  if(seen.has(id))throw Error("Duplicate size option: "+label);
  seen.add(id);return {id,label,price};
 });
}

app.get("/api/health",(q,s)=>s.json({ok:true,database:mongoose.connection.readyState===1?"connected":"disconnected"}));

app.post("/api/auth/register",rateLimit({windowMs:900000,limit:8}),async(q,s)=>{
 try{
  let name=String(q.body.name||"").trim().slice(0,80),email=String(q.body.email||"").trim().toLowerCase(),password=String(q.body.password||"");
  if(name.length<2)return s.status(400).json({message:"Enter your full name"});
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return s.status(400).json({message:"Enter a valid email"});
  if(password.length<8||password.length>128)return s.status(400).json({message:"Password must be 8 to 128 characters"});
  if(await User.findOne({email}))return s.status(409).json({message:"Account already exists. Please sign in."});
  let passwordHash=await bcrypt.hash(password,12),u=await User.create({name,email,passwordHash,verified:false,role:"customer"});
  await notify("New customer registration",["Name: "+name,"Email: "+email]);
  s.status(201).json({token:token(u),user:{id:u._id,name:u.name,email:u.email,role:u.role}});
 }catch(e){if(e.code===11000)return s.status(409).json({message:"Account already exists"});console.error(e);s.status(500).json({message:"Registration failed"});}
});

app.post("/api/auth/login",rateLimit({windowMs:900000,limit:12}),async(q,s)=>{
 try{
  let email=String(q.body.email||"").trim().toLowerCase(),password=String(q.body.password||""),u=await User.findOne({email});
  if(!u||u.role!=="customer"||!u.passwordHash||!await bcrypt.compare(password,u.passwordHash))
   return s.status(401).json({message:"Invalid email or password"});
  await notify("Customer sign-in",["Name: "+u.name,"Email: "+email,"Time: "+new Date().toISOString()]);
  s.json({token:token(u),user:{id:u._id,name:u.name,email:u.email,role:u.role}});
 }catch(e){console.error(e);s.status(500).json({message:"Login failed"});}
});
app.post("/api/admin/login",rateLimit({windowMs:900000,limit:10}),async(q,s)=>{
 let u=await User.findOne({email:String(q.body.email||"").toLowerCase(),role:"admin"});
 if(!u||!u.passwordHash||!await bcrypt.compare(String(q.body.password||""),u.passwordHash))
  return s.status(401).json({message:"Invalid admin credentials"});
 s.json({token:token(u)});
});

app.get("/api/products",async(q,s)=>{
 let filter={};
 if(q.query.search)filter.$or=[{"name.en":new RegExp(q.query.search,"i")},{"name.hi":new RegExp(q.query.search,"i")},{brand:new RegExp(q.query.search,"i")}];
 s.json({products:await Product.find(filter).sort({featured:-1,updatedAt:-1}).lean()});
});
app.get("/api/products/:slug",async(q,s)=>{
 let p=await Product.findOne({slug:q.params.slug}).lean();
 if(!p)return s.status(404).json({message:"Product not found"});
 s.json({product:p});
});
app.get("/api/offers",async(q,s)=>{
 let n=new Date();
 s.json({offers:await Offer.find({active:true,$and:[{$or:[{startAt:null},{startAt:{$lte:n}}]},{$or:[{endAt:null},{endAt:{$gte:n}}]}]}).lean()});
});
app.get("/api/settings/public",async(q,s)=>{
 let a=await Setting.find({key:{$in:["delivery","business","portfolio"]}}).lean();
 s.json({settings:Object.fromEntries(a.map(x=>[x.key,x.value]))});
});

app.post("/api/orders",auth(),async(q,s)=>{
 try{
  let {items,customer,address,paymentMethod,notes}=q.body;
  if(!Array.isArray(items)||!items.length||!customer?.phone||!address?.line1||!address?.city||!address?.pincode)
   return s.status(400).json({message:"Complete cart, phone and delivery address"});
  if(!["cod","pay_at_shop"].includes(paymentMethod))return s.status(400).json({message:"Choose COD or Pay at Shop"});
  let lines=[],subtotal=0;
  for(let i of items){
   let p=await Product.findOne({slug:String(i.slug)}),qty=Math.floor(+i.quantity);
   if(!p||!p.available||qty<1||qty>10000)return s.status(400).json({message:"Product unavailable or quantity invalid: "+i.slug});
   let chosen=null,unitPrice=Number(p.price||0);
   if(Array.isArray(p.variants)&&p.variants.length){
    chosen=p.variants.find(v=>String(v.id)===String(i.variantId||""));
    if(!chosen)return s.status(400).json({message:"Please select a valid size for "+(p.name?.en||p.slug)});
    unitPrice=Number(chosen.price);
   }else if(i.variantId)return s.status(400).json({message:"This product does not have size options"});
   let total=unitPrice*qty;subtotal+=total;
   lines.push({slug:p.slug,name:p.name,quantity:qty,unit:p.unit,variantId:chosen?.id,
    variantLabel:chosen?.label,unitPriceSnapshot:unitPrice,lineTotal:total});
  }
  let lat=Number(address.lat),lng=Number(address.lng),dist=null,shopLat=Number(process.env.BUSINESS_LAT),shopLng=Number(process.env.BUSINESS_LNG);
  if(Number.isFinite(lat)&&Number.isFinite(lng)&&Number.isFinite(shopLat)&&Number.isFinite(shopLng)){
   dist=distance(shopLat,shopLng,lat,lng);
   if(dist>+(process.env.DELIVERY_RADIUS_KM||80))return s.status(400).json({message:"Address appears outside delivery radius. Contact shop for manual review"});
  }else if(!address.manualReview)return s.status(400).json({message:"Add map coordinates or request manual delivery review"});
  let setting=await Setting.findOne({key:"delivery"}),cfg=setting?.value||{},fee=+(cfg.baseFee??process.env.DEFAULT_DELIVERY_FEE??0);
  if(dist!==null&&cfg.perKmFee)fee+=dist*+cfg.perKmFee;
  if(+cfg.freeAbove>0&&subtotal>=+cfg.freeAbove)fee=0;
  let order=await Order.create({
   orderNumber:"JCS-"+Date.now().toString().slice(-8)+crypto.randomBytes(2).toString("hex").toUpperCase(),
   user:q.user._id,customer:{name:customer.name||q.user.name,email:q.user.email,phone:String(customer.phone)},
   items:lines,subtotal,deliveryFee:fee,total:subtotal+fee,paymentMethod,
   address:{line1:address.line1,area:address.area,city:address.city,pincode:address.pincode,
    lat:Number.isFinite(lat)?lat:undefined,lng:Number.isFinite(lng)?lng:undefined},
   distanceKm:dist,notes:String(notes||"").slice(0,500)
  });
  await notify("New Jaju Cement Suppliers order "+order.orderNumber,[
   "Customer: "+order.customer.name,"Email: "+order.customer.email,"Phone: "+order.customer.phone,
   "Items: "+lines.map(x=>x.name.en+(x.variantLabel?" ("+x.variantLabel+")":"")+" x "+x.quantity+" @ ₹"+x.unitPriceSnapshot).join("; "),
   "Subtotal: ₹"+subtotal,"Delivery: ₹"+fee,"Total: ₹"+order.total,"Payment: "+paymentMethod,
   "Address: "+address.line1+", "+address.city+", "+address.pincode
  ]);
  try{await sendMail(q.user.email,"Order received: "+order.orderNumber,`Your order ${order.orderNumber} has been received. Total: ₹${order.total}. The shop will confirm availability and delivery.`);}
  catch(e){console.error("Customer email:",e.message);}
  s.status(201).json({order,message:"Order placed"});
 }catch(e){console.error(e);s.status(500).json({message:"Could not place order"});}
});
app.get("/api/orders/mine",auth(),async(q,s)=>s.json({orders:await Order.find({user:q.user._id}).sort({createdAt:-1}).lean()}));

app.get("/api/admin/overview",auth(true),async(q,s)=>{
 let [products,orders,customers]=await Promise.all([Product.countDocuments(),Order.countDocuments(),User.countDocuments({role:"customer"})]);
 s.json({stats:{products,orders,customers}});
});
app.get("/api/admin/products",auth(true),async(q,s)=>s.json({products:await Product.find().sort({updatedAt:-1}).lean()}));
app.post("/api/admin/products",auth(true),async(q,s)=>{
 try{
  let p={...q.body};p.slug=slug(p.slug||p.name?.en);p.variants=normalizeVariants(p.variants)||[];
  if(p.variants.length)p.price=p.variants[0].price;else p.price=Number(p.price||0);
  if(!Number.isFinite(p.price)||p.price<0)throw Error("Enter a valid price");
  p.priceUpdatedAt=new Date();s.status(201).json({product:await Product.create(p)});
 }catch(e){s.status(400).json({message:e.message||"Could not create product; check slug and required fields"});}
});
app.put("/api/admin/products/:id",auth(true),async(q,s)=>{
 try{
  let old=await Product.findById(q.params.id);if(!old)return s.status(404).json({message:"Not found"});
  let d={...q.body};
  if(d.variants!==undefined){d.variants=normalizeVariants(d.variants);if(d.variants.length)d.price=d.variants[0].price;}
  if(d.price!==undefined){d.price=Number(d.price);if(!Number.isFinite(d.price)||d.price<0)throw Error("Enter a valid price");}
  if((d.price!==undefined&&d.price!==old.price)||(d.variants!==undefined&&JSON.stringify(d.variants)!==JSON.stringify(old.variants||[])))d.priceUpdatedAt=new Date();
  if(d.slug)d.slug=slug(d.slug);
  s.json({product:await Product.findByIdAndUpdate(q.params.id,d,{new:true,runValidators:true})});
 }catch(e){s.status(400).json({message:e.message||"Could not update product"});}
});
app.delete("/api/admin/products/:id",auth(true),async(q,s)=>{await Product.findByIdAndDelete(q.params.id);s.json({message:"Deleted"});});
app.get("/api/admin/orders",auth(true),async(q,s)=>s.json({orders:await Order.find().sort({createdAt:-1}).lean()}));
app.put("/api/admin/orders/:id",auth(true),async(q,s)=>{
 let allowed=["received","confirmed","preparing","out_for_delivery","completed","cancelled"];
 if(!allowed.includes(q.body.status))return s.status(400).json({message:"Invalid status"});
 let o=await Order.findByIdAndUpdate(q.params.id,{status:q.body.status},{new:true});
 if(!o)return s.status(404).json({message:"Not found"});
 try{await sendMail(o.customer.email,"Order update "+o.orderNumber,"Your order status is now "+o.status);}catch{}
 s.json({order:o});
});
app.get("/api/admin/offers",auth(true),async(q,s)=>s.json({offers:await Offer.find().lean()}));
app.post("/api/admin/offers",auth(true),async(q,s)=>s.status(201).json({offer:await Offer.create(q.body)}));
app.delete("/api/admin/offers/:id",auth(true),async(q,s)=>{await Offer.findByIdAndDelete(q.params.id);s.json({message:"Deleted"});});
app.get("/api/admin/settings",auth(true),async(q,s)=>{
 let a=await Setting.find().lean();s.json({settings:Object.fromEntries(a.map(x=>[x.key,x.value]))});
});
app.put("/api/admin/settings/:key",auth(true),async(q,s)=>{
 if(!["delivery","portfolio","business"].includes(q.params.key))return s.status(400).json({message:"Invalid setting"});
 let x=await Setting.findOneAndUpdate({key:q.params.key},{key:q.params.key,value:q.body.value},{upsert:true,new:true});
 s.json({setting:x});
});

async function seed(){
 let email=(process.env.ADMIN_EMAIL||"").toLowerCase();
 if(email&&process.env.ADMIN_PASSWORD){
  let u=await User.findOne({email});
  if(!u){let hash=await bcrypt.hash(process.env.ADMIN_PASSWORD,12);u=await User.create({name:process.env.ADMIN_NAME||"Jaju Admin",email,role:"admin",verified:true,passwordHash:hash});}
 }
 if(!await Product.countDocuments())await Product.insertMany([
  {slug:"ultratech-cement-ppc",name:{en:"UltraTech PPC Cement",hi:"अल्ट्राटेक पीपीसी सीमेंट"},category:{en:"Cement",hi:"सीमेंट"},brand:"UltraTech",description:{en:"Add verified specifications and today's price in the admin panel.",hi:"प्रशासन पैनल में सही विवरण और आज की कीमत जोड़ें।"},image:"",price:0,variants:[],unit:"bag",available:true,featured:true},
  {slug:"pipes",name:{en:"Construction Pipes",hi:"निर्माण पाइप"},category:{en:"Pipes",hi:"पाइप"},description:{en:"Sample category — replace with actual stocked products.",hi:"नमूना श्रेणी — वास्तविक उत्पाद जोड़ें।"},price:0,variants:[],available:false},
  {slug:"paints",name:{en:"Paints",hi:"पेंट"},category:{en:"Paints",hi:"पेंट"},description:{en:"Sample category — replace with actual stocked products.",hi:"नमूना श्रेणी — वास्तविक उत्पाद जोड़ें।"},price:0,variants:[],available:false},
  {slug:"tiles",name:{en:"Tiles",hi:"टाइलें"},category:{en:"Tiles",hi:"टाइलें"},description:{en:"Sample category — replace with actual stocked products.",hi:"नमूना श्रेणी — वास्तविक उत्पाद जोड़ें।"},price:0,variants:[],available:false}
 ]);
}
mongoose.connect(process.env.MONGODB_URI).then(seed).then(()=>console.log("MongoDB connected")).catch(e=>console.error("MongoDB:",e.message));
app.listen(PORT,()=>console.log("Jaju Cement Suppliers listening on "+PORT));
